//! Windows 内核路由后端：IP Helper API (`CreateIpForwardEntry2` / `DeleteIpForwardEntry2` /
//! `NotifyRouteChange2`) + PowerShell NRPT Split DNS。

use super::{is_valid_resolver_domain, RouteBackend};
use crate::platform::system32_exe;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::mem::zeroed;
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, HANDLE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, ConvertInterfaceAliasToLuid, CreateIpForwardEntry2,
    DeleteIpForwardEntry2, FreeMibTable, GetBestRoute2, GetIpForwardTable2,
    InitializeIpForwardEntry, NotifyIpInterfaceChange, NotifyRouteChange2, SetIpForwardEntry2,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_INET,
};

pub(crate) const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub(crate) const NRPT_COMMENT: &str = "vpn-split-helper";

fn make_sockaddr_inet_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
    let mut sa: SOCKADDR_INET = unsafe { zeroed() };
    let mut v4: SOCKADDR_IN = unsafe { zeroed() };
    v4.sin_family = AF_INET;
    v4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    sa.Ipv4 = v4;
    sa
}

fn sockaddr_inet_to_v4(sa: &SOCKADDR_INET) -> Option<Ipv4Addr> {
    unsafe {
        if sa.si_family != AF_INET {
            return None;
        }
        Some(Ipv4Addr::from(sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()))
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(super) struct WinRouteBackend {
    gw_luid_cache: HashMap<Ipv4Addr, u64>,
    iface_luid_cache: HashMap<String, Option<u64>>,
    existing: HashMap<(Ipv4Addr, u8), Vec<(u64, Ipv4Addr)>>,
}

impl WinRouteBackend {
    fn open() -> Result<Self, String> {
        let mut existing: HashMap<(Ipv4Addr, u8), Vec<(u64, Ipv4Addr)>> = HashMap::new();
        let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        let err = unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) };
        if err != NO_ERROR {
            return Err(format!("读取 Windows 路由表失败（错误码 {}）", err));
        }
        if !table_ptr.is_null() {
            unsafe {
                let count = (*table_ptr).NumEntries as usize;
                let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
                for row in rows {
                    let Some(dst) = sockaddr_inet_to_v4(&row.DestinationPrefix.Prefix) else {
                        continue;
                    };
                    let prefix_len = row.DestinationPrefix.PrefixLength;
                    let next_hop =
                        sockaddr_inet_to_v4(&row.NextHop).unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let luid = row.InterfaceLuid.Value;
                    existing
                        .entry((dst, prefix_len))
                        .or_default()
                        .push((luid, next_hop));
                }
                FreeMibTable(table_ptr.cast());
            }
        }
        Ok(Self {
            gw_luid_cache: HashMap::new(),
            iface_luid_cache: HashMap::new(),
            existing,
        })
    }

    fn resolve_gw_luid(&mut self, gw: Ipv4Addr) -> Result<u64, i32> {
        if let Some(&luid) = self.gw_luid_cache.get(&gw) {
            return Ok(luid);
        }
        let dst = make_sockaddr_inet_v4(gw);
        let mut best: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
        let mut best_src: SOCKADDR_INET = unsafe { zeroed() };
        let err = unsafe {
            GetBestRoute2(
                std::ptr::null(),
                0,
                std::ptr::null(),
                &dst,
                0,
                &mut best,
                &mut best_src,
            )
        };
        if err != NO_ERROR {
            return Err(err as i32);
        }
        let luid = unsafe { best.InterfaceLuid.Value };
        self.gw_luid_cache.insert(gw, luid);
        Ok(luid)
    }

    fn resolve_iface_luid(&mut self, iface: &str) -> Option<u64> {
        if let Some(&cached) = self.iface_luid_cache.get(iface) {
            return cached;
        }
        let wide = to_wide_null(iface);
        let mut luid: NET_LUID_LH = unsafe { zeroed() };
        let err = unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) };
        let res = if err == NO_ERROR {
            Some(unsafe { luid.Value })
        } else {
            None
        };
        self.iface_luid_cache.insert(iface.to_string(), res);
        res
    }

    fn build_row(luid_val: u64, dst: Ipv4Addr, prefix: u32, next_hop: Ipv4Addr) -> MIB_IPFORWARD_ROW2 {
        let mut row: MIB_IPFORWARD_ROW2 = unsafe { zeroed() };
        unsafe { InitializeIpForwardEntry(&mut row) };
        row.InterfaceLuid.Value = luid_val;
        row.DestinationPrefix.Prefix = make_sockaddr_inet_v4(dst);
        row.DestinationPrefix.PrefixLength = prefix as u8;
        row.NextHop = make_sockaddr_inet_v4(next_hop);
        row.Metric = 0;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row
    }

    fn upsert_route(
        &mut self,
        luid_val: u64,
        dst: Ipv4Addr,
        prefix: u32,
        next_hop: Ipv4Addr,
    ) -> Result<(), i32> {
        let key = (dst, prefix as u8);
        if let Some(old_entries) = self.existing.get(&key).cloned() {
            for (old_luid, old_nh) in old_entries {
                if old_luid != luid_val || old_nh != next_hop {
                    let del_row = Self::build_row(old_luid, dst, prefix, old_nh);
                    let _ = unsafe { DeleteIpForwardEntry2(&del_row) };
                }
            }
        }

        let row = Self::build_row(luid_val, dst, prefix, next_hop);
        let err = unsafe { CreateIpForwardEntry2(&row) };
        let final_err = if err == ERROR_OBJECT_ALREADY_EXISTS {
            unsafe { SetIpForwardEntry2(&row) }
        } else {
            err
        };
        if final_err == NO_ERROR {
            self.existing.insert(key, vec![(luid_val, next_hop)]);
            Ok(())
        } else {
            Err(final_err as i32)
        }
    }
}

pub(super) fn open_backend() -> Result<WinRouteBackend, String> {
    WinRouteBackend::open()
}

fn run_powershell(script: &str) -> Result<String, i32> {
    let out = Command::new(system32_exe(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.raw_os_error().unwrap_or(ERROR_ACCESS_DENIED as i32))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("Access is denied") || stderr.contains("拒绝访问") {
            Err(ERROR_ACCESS_DENIED as i32)
        } else {
            Err(1)
        }
    }
}

pub(crate) fn build_nrpt_add_script(domain: &str, nameservers: &[Ipv4Addr]) -> String {
    let ns_list: Vec<String> = nameservers.iter().map(|ip| format!("'{}'", ip)).collect();
    let ns_array = ns_list.join(",");
    let namespace = format!(".{}", domain);
    format!(
        "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{comment}' -and $_.Namespace -contains '{ns}' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; \
         Add-DnsClientNrptRule -Namespace '{ns}' -NameServers @({servers}) -Comment '{comment}' | Out-Null",
        comment = NRPT_COMMENT,
        ns = namespace,
        servers = ns_array,
    )
}

pub(crate) fn build_nrpt_prune_script(keep: &HashSet<String>) -> String {
    if keep.is_empty() {
        format!(
            "$r = @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{comment}' }}); \
             $r | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; \
             Write-Output $r.Count",
            comment = NRPT_COMMENT,
        )
    } else {
        let mut sorted: Vec<String> = keep.iter().map(|d| format!("'.{}'", d)).collect();
        sorted.sort();
        let keep_array = sorted.join(",");
        format!(
            "$keep = @({keep}); \
             $r = @(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{comment}' -and -not ($_.Namespace | Where-Object {{ $keep -contains $_ }}) }}); \
             $r | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; \
             Write-Output $r.Count",
            comment = NRPT_COMMENT,
            keep = keep_array,
        )
    }
}

impl RouteBackend for WinRouteBackend {
    fn delete_route(&mut self, dst: Ipv4Addr, prefix: u32) -> Result<(), i32> {
        let key = (dst, prefix as u8);
        let Some(entries) = self.existing.remove(&key) else {
            return Ok(());
        };
        let mut last_err = NO_ERROR;
        for (luid, next_hop) in entries {
            let row = Self::build_row(luid, dst, prefix, next_hop);
            let err = unsafe { DeleteIpForwardEntry2(&row) };
            if err != NO_ERROR && err != ERROR_NOT_FOUND {
                last_err = err;
            }
        }
        if last_err == NO_ERROR {
            Ok(())
        } else {
            Err(last_err as i32)
        }
    }

    fn add_or_change_route(&mut self, dst: Ipv4Addr, prefix: u32, gw: Ipv4Addr) -> Result<(), i32> {
        let luid = self.resolve_gw_luid(gw)?;
        self.upsert_route(luid, dst, prefix, gw)
    }

    fn add_or_change_iface_route(
        &mut self,
        dst: Ipv4Addr,
        prefix: u32,
        iface: &str,
    ) -> Option<Result<(), i32>> {
        let luid = self.resolve_iface_luid(iface)?;
        Some(self.upsert_route(luid, dst, prefix, Ipv4Addr::UNSPECIFIED))
    }

    fn dns_add(&mut self, domain: &str, nameservers: &[Ipv4Addr]) -> Result<(), i32> {
        if !is_valid_resolver_domain(domain) || nameservers.is_empty() {
            return Ok(());
        }
        let script = build_nrpt_add_script(domain, nameservers);
        run_powershell(&script).map(|_| ())
    }

    fn dns_prune(&mut self, keep: &HashSet<String>) -> Result<usize, i32> {
        let script = build_nrpt_prune_script(keep);
        let out = run_powershell(&script)?;
        Ok(out.trim().parse::<usize>().unwrap_or(0))
    }

    fn flush_dns(&mut self) {
        let _ = Command::new(system32_exe("ipconfig.exe"))
            .arg("/flushdns")
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }

    fn is_permission_error(&self, code: i32) -> bool {
        code == ERROR_ACCESS_DENIED as i32
    }
}

struct WatcherSignal {
    fired: Mutex<bool>,
    cv: Condvar,
}

impl WatcherSignal {
    fn notify(&self) {
        if let Ok(mut g) = self.fired.lock() {
            *g = true;
            self.cv.notify_all();
        }
    }
}

unsafe extern "system" fn on_route_change(
    ctx: *const c_void,
    _row: *const MIB_IPFORWARD_ROW2,
    _notif: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        let sig = &*(ctx as *const WatcherSignal);
        sig.notify();
    }
}

unsafe extern "system" fn on_iface_change(
    ctx: *const c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _notif: MIB_NOTIFICATION_TYPE,
) {
    if !ctx.is_null() {
        let sig = &*(ctx as *const WatcherSignal);
        sig.notify();
    }
}

/// 阻塞监听 Windows 网络与路由变更事件（`NotifyRouteChange2` + `NotifyIpInterfaceChange`）。
pub struct RouteWatcher {
    route_handle: HANDLE,
    iface_handle: HANDLE,
    signal: Arc<WatcherSignal>,
    route_ctx: *const WatcherSignal,
    iface_ctx: *const WatcherSignal,
}

impl RouteWatcher {
    pub fn open() -> Result<Self, String> {
        let signal = Arc::new(WatcherSignal {
            fired: Mutex::new(false),
            cv: Condvar::new(),
        });
        let route_ctx = Arc::into_raw(Arc::clone(&signal));
        let mut route_handle: HANDLE = std::ptr::null_mut();
        let err1 = unsafe {
            NotifyRouteChange2(
                AF_INET,
                Some(on_route_change),
                route_ctx.cast(),
                false,
                &mut route_handle,
            )
        };
        if err1 != NO_ERROR {
            unsafe { drop(Arc::from_raw(route_ctx)) };
            return Err(format!("注册 Windows 路由事件监听失败（错误码 {}）", err1));
        }

        let iface_ctx = Arc::into_raw(Arc::clone(&signal));
        let mut iface_handle: HANDLE = std::ptr::null_mut();
        let err2 = unsafe {
            NotifyIpInterfaceChange(
                AF_INET,
                Some(on_iface_change),
                iface_ctx.cast(),
                false,
                &mut iface_handle,
            )
        };
        if err2 != NO_ERROR {
            unsafe {
                let _ = CancelMibChangeNotify2(route_handle);
                drop(Arc::from_raw(route_ctx));
                drop(Arc::from_raw(iface_ctx));
            }
            return Err(format!("注册 Windows 接口事件监听失败（错误码 {}）", err2));
        }

        Ok(Self {
            route_handle,
            iface_handle,
            signal,
            route_ctx,
            iface_ctx,
        })
    }

    pub fn wait_event(&self, timeout_ms: i32) -> bool {
        let timeout = Duration::from_millis(timeout_ms.max(0) as u64);
        let Ok(mut fired) = self.signal.fired.lock() else {
            return false;
        };
        if *fired {
            *fired = false;
            return true;
        }
        let Ok((mut guard, _)) = self.signal.cv.wait_timeout(fired, timeout) else {
            return false;
        };
        let was_fired = *guard;
        *guard = false;
        was_fired
    }

    pub fn drain(&self) {
        if let Ok(mut fired) = self.signal.fired.lock() {
            *fired = false;
        }
    }
}

impl Drop for RouteWatcher {
    fn drop(&mut self) {
        unsafe {
            if !self.route_handle.is_null() {
                let _ = CancelMibChangeNotify2(self.route_handle);
            }
            if !self.iface_handle.is_null() {
                let _ = CancelMibChangeNotify2(self.iface_handle);
            }
            // CancelMibChangeNotify2 保证所有进行中的回调已结束后才返回，此处安全回收引用计数
            if !self.route_ctx.is_null() {
                drop(Arc::from_raw(self.route_ctx));
            }
            if !self.iface_ctx.is_null() {
                drop(Arc::from_raw(self.iface_ctx));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nrpt_scripts() {
        let add = build_nrpt_add_script(
            "corp.internal",
            &[Ipv4Addr::new(10, 0, 0, 53), Ipv4Addr::new(10, 0, 0, 54)],
        );
        assert!(add.contains("-Namespace '.corp.internal'"));
        assert!(add.contains("-NameServers @('10.0.0.53','10.0.0.54')"));
        assert!(add.contains("-Comment 'vpn-split-helper'"));

        let empty_prune = build_nrpt_prune_script(&HashSet::new());
        assert!(empty_prune.contains("vpn-split-helper"));
        assert!(!empty_prune.contains("$keep"));

        let mut keep = HashSet::new();
        keep.insert("a.corp".to_string());
        keep.insert("b.corp".to_string());
        let prune = build_nrpt_prune_script(&keep);
        assert!(prune.contains("'.a.corp','.b.corp'"));
    }
}
