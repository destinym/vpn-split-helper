//! Windows 平台实现：IP Helper API + UAC (`ShellExecuteExW`) + 计划任务守护进程 + Win32 ICMP。

use super::{format_unix_secs_utc, PhysInterface, RouteLookup, VpnStatus};
use crate::fsutil::{
    read_to_string_nofollow, unique_temp_path, write_atomic, write_new_secure_temp_file,
};
use crate::network::AppPaths;
use crate::route_ctl;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::mem::{size_of, zeroed};
use std::net::Ipv4Addr;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_BUFFER_OVERFLOW, ERROR_CANCELLED, INVALID_HANDLE_VALUE,
    NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToAlias, FreeMibTable, GetAdaptersAddresses, GetBestRoute2,
    GetIpForwardTable2, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, GAA_FLAG_INCLUDE_GATEWAYS,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, ICMP_ECHO_REPLY, IF_TYPE_PPP,
    IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, SOCKADDR, SOCKADDR_IN, SOCKADDR_INET,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE};
use windows_sys::Win32::UI::Shell::{
    ShellExecuteExW, ShellExecuteW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{SW_HIDE, SW_SHOWNORMAL};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DAEMON_TASK_NAME: &str = r"\VPNSplitHelperAutoswitch";
const NRPT_COMMENT: &str = "vpn-split-helper";

pub(crate) fn system32_exe(rel: &str) -> PathBuf {
    let root = env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".to_string());
    PathBuf::from(root).join("System32").join(rel)
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn pwstr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *ptr.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
}

unsafe fn sockaddr_to_v4(sa: *const SOCKADDR) -> Option<Ipv4Addr> {
    if sa.is_null() || (*sa).sa_family != AF_INET {
        return None;
    }
    let sin = &*(sa as *const SOCKADDR_IN);
    Some(Ipv4Addr::from(sin.sin_addr.S_un.S_addr.to_ne_bytes()))
}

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

pub fn default_data_dir() -> PathBuf {
    if let Ok(profile) = env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return PathBuf::from(profile).join(".chnroute-gui");
        }
    }
    if let Ok(appdata) = env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("VPNSplitHelper");
        }
    }
    PathBuf::from(".chnroute-gui")
}

pub fn is_valid_iface_name(iface: &str) -> bool {
    if iface.is_empty() || iface.chars().count() > 64 {
        return false;
    }
    if iface.trim() != iface {
        return false;
    }
    !iface.chars().any(|c| c.is_control())
}

fn is_tunnel_keyword(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    const KEYWORDS: &[&str] = &[
        "wintun",
        "wireguard",
        "openvpn",
        "tap-win",
        "tap-windows",
        "clash",
        "mihomo",
        "sing-box",
        "tailscale",
        "zerotier",
        "anyconnect",
        "globalprotect",
        "fortinet",
        "sangfor",
        "easyconnect",
        "atrust",
        "nordlynx",
        "mullvad",
        "cloudflare",
        "warp",
        "vpn",
        "tunnel",
        "utun",
        "ipsec",
        "l2tp",
        "pptp",
        "sstp",
        "ppp",
    ];
    KEYWORDS.iter().any(|k| low.contains(k))
}

fn is_tunnel_adapter(if_type: u32, friendly: &str, desc: &str) -> bool {
    matches!(if_type, IF_TYPE_PPP | IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL)
        || is_tunnel_keyword(friendly)
        || is_tunnel_keyword(desc)
}

#[derive(Clone, Debug)]
struct AdapterInfo {
    luid: u64,
    friendly_name: String,
    description: String,
    if_type: u32,
    oper_up: bool,
    metric: u32,
    ip: Option<Ipv4Addr>,
    gateway: Option<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
}

fn enumerate_adapters() -> Vec<AdapterInfo> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size: u32 = 16 * 1024;
    let mut buf: Vec<u8> = vec![0u8; size as usize];

    for _ in 0..3 {
        let ret = unsafe {
            GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if ret == NO_ERROR {
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(size as usize, 0);
            continue;
        }
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    unsafe {
        while !cur.is_null() {
            let a = &*cur;
            let friendly_name = pwstr_to_string(a.FriendlyName);
            let description = pwstr_to_string(a.Description);
            let luid = a.Luid.Value;

            let mut ip = None;
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                if let Some(v4) = sockaddr_to_v4((*u).Address.lpSockaddr) {
                    if !v4.is_unspecified() && !v4.is_link_local() {
                        ip = Some(v4);
                        break;
                    }
                }
                u = (*u).Next;
            }

            let mut gateway = None;
            let mut g = a.FirstGatewayAddress;
            while !g.is_null() {
                if let Some(v4) = sockaddr_to_v4((*g).Address.lpSockaddr) {
                    if !v4.is_unspecified() {
                        gateway = Some(v4);
                        break;
                    }
                }
                g = (*g).Next;
            }

            let mut dns = Vec::new();
            let mut d = a.FirstDnsServerAddress;
            while !d.is_null() {
                if let Some(v4) = sockaddr_to_v4((*d).Address.lpSockaddr) {
                    if !v4.is_unspecified() && !v4.is_loopback() && !dns.contains(&v4) {
                        dns.push(v4);
                    }
                }
                d = (*d).Next;
            }

            out.push(AdapterInfo {
                luid,
                friendly_name,
                description,
                if_type: a.IfType,
                oper_up: a.OperStatus == IfOperStatusUp,
                metric: a.Ipv4Metric,
                ip,
                gateway,
                dns,
            });
            cur = a.Next;
        }
    }
    out
}

pub fn is_tunnel_iface(iface: &str) -> bool {
    let adapters = enumerate_adapters();
    if let Some(a) = adapters.iter().find(|a| a.friendly_name == iface) {
        return is_tunnel_adapter(a.if_type, &a.friendly_name, &a.description);
    }
    is_tunnel_keyword(iface)
}

pub fn format_timestamp_now() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| format_unix_secs_utc(d.as_secs()))
        .unwrap_or_else(|_| "未知".to_string())
}

pub fn format_file_mtime(path: &Path) -> String {
    fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| format_unix_secs_utc(d.as_secs()))
        .unwrap_or_default()
}

pub fn get_physical_interfaces() -> Vec<PhysInterface> {
    let mut adapters: Vec<AdapterInfo> = enumerate_adapters()
        .into_iter()
        .filter(|a| {
            a.oper_up
                && a.if_type != IF_TYPE_SOFTWARE_LOOPBACK
                && !is_tunnel_adapter(a.if_type, &a.friendly_name, &a.description)
                && a.gateway.is_some()
        })
        .collect();
    adapters.sort_by_key(|a| a.metric);

    adapters
        .into_iter()
        .map(|a| PhysInterface {
            device: a.friendly_name.clone(),
            name: if a.description.is_empty() {
                a.friendly_name
            } else {
                a.description
            },
            ip: a.ip.map(|v| v.to_string()).unwrap_or_default(),
            gateway: a.gateway.map(|v| v.to_string()).unwrap_or_default(),
        })
        .collect()
}

pub fn get_physical_dns_servers(phys_ifaces: &[PhysInterface], gw: &str) -> Vec<String> {
    let mut servers = Vec::new();
    let mut seen = HashSet::new();

    let target_iface = phys_ifaces
        .iter()
        .find(|i| i.gateway == gw)
        .or_else(|| phys_ifaces.first());

    if let Some(iface) = target_iface {
        let adapters = enumerate_adapters();
        if let Some(a) = adapters.iter().find(|a| a.friendly_name == iface.device) {
            for ip in &a.dns {
                let s = ip.to_string();
                if seen.insert(s.clone()) {
                    servers.push(s);
                }
            }
        }
    }

    if servers.is_empty() {
        if let Ok(gw_ip) = gw.trim().parse::<Ipv4Addr>() {
            servers.push(gw_ip.to_string());
        }
    }
    servers
}

fn is_private_v4(ip: Ipv4Addr, prefix: u8) -> bool {
    if prefix < 8 {
        return false;
    }
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

pub fn detect_vpn_status() -> VpnStatus {
    let adapters = enumerate_adapters();
    let by_luid: HashMap<u64, &AdapterInfo> = adapters.iter().map(|a| (a.luid, a)).collect();

    let mut vpn_ifaces = Vec::new();
    let mut corp_candidates = Vec::new();
    let mut default_iface = String::new();
    let mut default_gw = String::new();
    let mut best_default_metric = u32::MAX;

    let mut table_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let err = unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) };
    if err == NO_ERROR && !table_ptr.is_null() {
        unsafe {
            let count = (*table_ptr).NumEntries as usize;
            let rows = std::slice::from_raw_parts((*table_ptr).Table.as_ptr(), count);
            for row in rows {
                let Some(dst) = sockaddr_inet_to_v4(&row.DestinationPrefix.Prefix) else {
                    continue;
                };
                let prefix = row.DestinationPrefix.PrefixLength;
                let nh = sockaddr_inet_to_v4(&row.NextHop).unwrap_or(Ipv4Addr::UNSPECIFIED);
                let luid = row.InterfaceLuid.Value;
                let Some(adapter) = by_luid.get(&luid) else {
                    continue;
                };
                let eff_metric = row.Metric.saturating_add(adapter.metric);

                if prefix == 0 && dst.is_unspecified() && eff_metric < best_default_metric {
                    best_default_metric = eff_metric;
                    default_iface = adapter.friendly_name.clone();
                    default_gw = if nh.is_unspecified() {
                        String::new()
                    } else {
                        nh.to_string()
                    };
                }

                let is_tun = is_tunnel_adapter(
                    adapter.if_type,
                    &adapter.friendly_name,
                    &adapter.description,
                );
                if !is_tun {
                    continue;
                }

                let is_default_cover = (prefix == 0 && dst.is_unspecified())
                    || (prefix == 1
                        && (dst == Ipv4Addr::new(0, 0, 0, 0) || dst == Ipv4Addr::new(128, 0, 0, 0)));
                if is_default_cover {
                    if !vpn_ifaces.contains(&adapter.friendly_name) {
                        vpn_ifaces.push(adapter.friendly_name.clone());
                    }
                } else if is_private_v4(dst, prefix) {
                    if !corp_candidates.contains(&adapter.friendly_name) {
                        corp_candidates.push(adapter.friendly_name.clone());
                    }
                }
            }
            FreeMibTable(table_ptr.cast());
        }
    }

    let corp_interfaces: Vec<String> = corp_candidates
        .into_iter()
        .filter(|i| !vpn_ifaces.contains(i))
        .collect();

    VpnStatus {
        active: !vpn_ifaces.is_empty(),
        interfaces: vpn_ifaces,
        corp_interfaces,
        default_interface: default_iface,
        default_gateway: default_gw,
    }
}

pub fn lookup_route(ip: &str) -> Result<RouteLookup, String> {
    let target: Ipv4Addr = ip
        .trim()
        .parse()
        .map_err(|_| format!("无效 IPv4 地址：{}", ip))?;
    let dst = make_sockaddr_inet_v4(target);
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
        return Err(format!("路由查询失败（Win32 错误码 {}）", err));
    }

    let mut alias_buf = [0u16; 257];
    let iface = unsafe {
        if ConvertInterfaceLuidToAlias(&best.InterfaceLuid, alias_buf.as_mut_ptr(), alias_buf.len())
            == NO_ERROR
        {
            pwstr_to_string(alias_buf.as_ptr())
        } else {
            format!("if#{}", best.InterfaceIndex)
        }
    };

    let nh = sockaddr_inet_to_v4(&best.NextHop).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let gateway = if nh.is_unspecified() {
        String::new()
    } else {
        nh.to_string()
    };
    let dest_ip =
        sockaddr_inet_to_v4(&best.DestinationPrefix.Prefix).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let prefix = best.DestinationPrefix.PrefixLength as u32;
    let mask = route_ctl::prefix_to_mask(prefix).to_string();

    Ok(RouteLookup {
        iface,
        gateway,
        dest: dest_ip.to_string(),
        mask,
    })
}

pub fn has_managed_resolvers() -> bool {
    let script = format!(
        "@(Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq '{}' }}).Count",
        NRPT_COMMENT
    );
    Command::new(system32_exe(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<usize>().ok())
        .map(|n| n > 0)
        .unwrap_or(false)
}

fn quote_win_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..backslashes * 2 + 1 {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(ch);
            }
        }
    }
    for _ in 0..backslashes * 2 {
        out.push('\\');
    }
    out.push('"');
    out
}

fn run_elevated_self(args: &[String]) -> Result<String, String> {
    let exe_path =
        env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径：{}", e))?;
    let out_path = unique_temp_path("chnroute_out", "txt");

    let mut full_args = args.to_vec();
    full_args.push("--out".to_string());
    full_args.push(out_path.to_string_lossy().to_string());

    let params_str: String = full_args
        .iter()
        .map(|a| quote_win_arg(a))
        .collect::<Vec<_>>()
        .join(" ");

    let verb = to_wide_null("runas");
    let file = to_wide_null(&exe_path.to_string_lossy());
    let params = to_wide_null(&params_str);

    let mut sei: SHELLEXECUTEINFOW = unsafe { zeroed() };
    sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = SW_HIDE;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        let _ = fs::remove_file(&out_path);
        if code == ERROR_CANCELLED {
            return Err("你取消了管理员权限授权（UAC）".to_string());
        }
        return Err(format!("请求管理员权限失败（Win32 错误码 {}）", code));
    }

    let mut exit_code: u32 = 1;
    if !sei.hProcess.is_null() {
        unsafe {
            WaitForSingleObject(sei.hProcess, INFINITE);
            GetExitCodeProcess(sei.hProcess, &mut exit_code);
            CloseHandle(sei.hProcess);
        }
    }

    let output = read_to_string_nofollow(&out_path).unwrap_or_default();
    let _ = fs::remove_file(&out_path);
    let trimmed = output.trim().to_string();

    if exit_code == 0 {
        Ok(trimmed)
    } else if trimmed.is_empty() {
        Err(format!("提权子进程执行失败（退出码 {}）", exit_code))
    } else {
        Err(trimmed)
    }
}

pub fn run_admin_route_batch(batch_body: &str) -> Result<String, String> {
    let batch_sha256 = route_ctl::sha256_hex(batch_body.as_bytes());
    let tmp_path = write_new_secure_temp_file("chnroute_rs", "batch", batch_body.as_bytes())?;
    let args = vec![
        "--apply-route-batch".to_string(),
        tmp_path.to_string_lossy().to_string(),
        "--sha256".to_string(),
        batch_sha256,
    ];
    let res = run_elevated_self(&args);
    let _ = fs::remove_file(&tmp_path);
    res
}

fn daemon_helper_path() -> PathBuf {
    let base = env::var("ProgramFiles")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Program Files".to_string());
    PathBuf::from(base)
        .join("VPNSplitHelperDaemon")
        .join("VPNSplitHelper.exe")
}

fn legacy_programdata_helper_path() -> PathBuf {
    let base = env::var("ProgramData")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\ProgramData".to_string());
    PathBuf::from(base)
        .join("VPNSplitHelper")
        .join("VPNSplitHelper.exe")
}

fn lock_down_daemon_dir_acl(dir: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("检查守护进程目录属性失败：{}", e))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err("守护进程目录存在异常链接，已拒绝安装".to_string());
    }
    let dir_str = dir.to_string_lossy().to_string();
    // 禁用继承，仅授予 SYSTEM 与 Administrators 完全控制权限、标准用户只读执行权限
    let out = Command::new(system32_exe("icacls.exe"))
        .args([
            dir_str.as_str(),
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "/grant:r",
            "*S-1-5-32-545:(OI)(CI)RX",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 icacls 加固目录权限失败：{}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(format!(
            "加固守护进程目录权限失败：{}",
            if !stderr.is_empty() { stderr } else { stdout }
        ));
    }
    Ok(())
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn daemon_status() -> (bool, bool) {
    let Ok(out) = Command::new(system32_exe("schtasks.exe"))
        .args(["/Query", "/TN", DAEMON_TASK_NAME, "/FO", "LIST"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return (false, false);
    };
    if !out.status.success() {
        return (false, false);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let running = text.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        (low.contains("status:") && low.contains("running"))
            || (l.contains("状态:") && l.contains("正在运行"))
    });
    (true, running)
}

pub fn install_daemon(paths: &AppPaths) -> Result<String, String> {
    let exe_path =
        env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径：{}", e))?;
    let exe_bytes =
        fs::read(&exe_path).map_err(|e| format!("读取当前可执行文件失败：{}", e))?;
    let exe_sha256 = route_ctl::sha256_hex(&exe_bytes);

    let data_dir_str = paths.data_dir.to_string_lossy().to_string();
    if data_dir_str.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("数据目录路径包含非法控制字符".to_string());
    }

    let args = vec![
        "--install-daemon".to_string(),
        "--data-dir".to_string(),
        data_dir_str,
        "--sha256".to_string(),
        exe_sha256,
    ];
    run_elevated_self(&args)?;
    Ok("已开启「切网自动切换」后台守护（Windows 计划任务），后续切换 Wi-Fi / 热点时将自动免密更新路由".to_string())
}

pub fn uninstall_daemon() -> Result<String, String> {
    run_elevated_self(&["--uninstall-daemon".to_string()])?;
    Ok("已停用并卸载「切网自动切换」后台守护".to_string())
}

/// 在提权子进程中安装 SYSTEM 级计划任务（供 `main.rs --install-daemon` 调用）。
/// 始终仅复制当前自身可执行文件，不接受外部指定 `--src-exe`。
pub fn handle_install_daemon_elevated(
    data_dir: &Path,
    expected_sha256: &str,
) -> Result<String, String> {
    let expected = expected_sha256.trim();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("可执行文件 SHA-256 参数格式无效，已拒绝安装守护进程".to_string());
    }
    let self_exe =
        env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径：{}", e))?;
    let bytes = fs::read(&self_exe).map_err(|e| format!("读取当前可执行文件失败：{}", e))?;
    let actual = route_ctl::sha256_hex(&bytes);
    if !actual.eq_ignore_ascii_case(expected) {
        return Err("可执行文件 SHA-256 校验失败，已拒绝安装守护进程".to_string());
    }

    let schtasks = system32_exe("schtasks.exe");
    // 先停止已有任务，避免目标 exe 被占用无法覆盖
    let _ = Command::new(&schtasks)
        .args(["/End", "/TN", DAEMON_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let helper_dst = daemon_helper_path();
    if let Some(parent) = helper_dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建守护进程目录失败：{}", e))?;
        lock_down_daemon_dir_acl(parent)?;
    }
    write_atomic(&helper_dst, &bytes, 0o755)
        .map_err(|e| format!("写入守护进程程序失败：{}", e))?;

    // 清理旧版本遗留在 ProgramData 的守护进程副本
    let legacy = legacy_programdata_helper_path();
    if legacy != helper_dst && legacy.exists() {
        let _ = fs::remove_file(&legacy);
    }

    let args_str = format!(
        "--daemon --data-dir {}",
        quote_win_arg(&data_dir.to_string_lossy())
    );
    let task_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>999</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{cmd}</Command>
      <Arguments>{args}</Arguments>
    </Exec>
  </Actions>
</Task>"#,
        cmd = xml_escape(&helper_dst.to_string_lossy()),
        args = xml_escape(&args_str),
    );

    // Windows Task Scheduler 偏好 UTF-16 LE with BOM
    let mut xml_bytes = vec![0xFFu8, 0xFEu8];
    for u in task_xml.encode_utf16() {
        xml_bytes.extend_from_slice(&u.to_le_bytes());
    }
    let tmp_xml = write_new_secure_temp_file("chnroute_task", "xml", &xml_bytes)?;

    let create_out = Command::new(&schtasks)
        .args([
            "/Create",
            "/F",
            "/TN",
            DAEMON_TASK_NAME,
            "/XML",
            &tmp_xml.to_string_lossy(),
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = fs::remove_file(&tmp_xml);

    let out = create_out.map_err(|e| format!("调用 schtasks 失败：{}", e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(format!(
            "注册计划任务失败：{}",
            if !stderr.is_empty() { stderr } else { stdout }
        ));
    }

    let _ = Command::new(&schtasks)
        .args(["/Run", "/TN", DAEMON_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    Ok("ok".to_string())
}

/// 在提权子进程中卸载计划任务（供 `main.rs --uninstall-daemon` 调用）。
pub fn handle_uninstall_daemon_elevated() -> Result<String, String> {
    let schtasks = system32_exe("schtasks.exe");
    let _ = Command::new(&schtasks)
        .args(["/End", "/TN", DAEMON_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let _ = Command::new(&schtasks)
        .args(["/Delete", "/F", "/TN", DAEMON_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let helper = daemon_helper_path();
    if helper.exists() {
        let _ = fs::remove_file(&helper);
    }
    let legacy = legacy_programdata_helper_path();
    if legacy != helper && legacy.exists() {
        let _ = fs::remove_file(&legacy);
    }
    Ok("ok".to_string())
}

pub fn icmp_ping_ms(ip: &str) -> Option<f64> {
    let v4: Ipv4Addr = ip.parse().ok()?;
    let handle = unsafe { IcmpCreateFile() };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }
    let payload = [0x61u8; 32];
    let mut reply_buf = vec![0u8; size_of::<ICMP_ECHO_REPLY>() + payload.len() + 32];
    let dest_addr = u32::from_ne_bytes(v4.octets());
    let count = unsafe {
        IcmpSendEcho(
            handle,
            dest_addr,
            payload.as_ptr().cast(),
            payload.len() as u16,
            std::ptr::null(),
            reply_buf.as_mut_ptr().cast(),
            reply_buf.len() as u32,
            1000,
        )
    };
    unsafe {
        IcmpCloseHandle(handle);
    }
    if count == 0 {
        return None;
    }
    let reply = unsafe { &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY) };
    if reply.Status == 0 {
        Some(reply.RoundTripTime as f64)
    } else {
        None
    }
}

pub fn http_get_text(url: &str) -> Result<String, String> {
    let out = Command::new(system32_exe("curl.exe"))
        .args([
            "-fsSL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "10",
            "--max-time",
            "25",
            url,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn open_url(url: &str) -> Result<(), String> {
    let verb = to_wide_null("open");
    let target = to_wide_null(url);
    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (ret as isize) > 32 {
        Ok(())
    } else {
        Err("打开链接失败".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_tunnel_keyword() {
        assert!(is_tunnel_keyword("Wintun Userspace Tunnel"));
        assert!(is_tunnel_keyword("Clash"));
        assert!(is_tunnel_keyword("WireGuard Tunnel"));
        assert!(is_tunnel_keyword("TAP-Windows Adapter V9"));
        assert!(is_tunnel_keyword("Sangfor SSL VPN CSClient VNIC"));
        assert!(!is_tunnel_keyword("Intel(R) Wi-Fi 6 AX201 160MHz"));
        assert!(!is_tunnel_keyword("Realtek PCIe GbE Family Controller"));
        assert!(!is_tunnel_keyword("以太网"));
    }

    #[test]
    fn test_quote_win_arg() {
        assert_eq!(quote_win_arg("--daemon"), "--daemon");
        assert_eq!(
            quote_win_arg(r"C:\Program Files\App\a.exe"),
            r#""C:\Program Files\App\a.exe""#
        );
        assert_eq!(quote_win_arg(r#"a"b"#), r#""a\"b""#);
    }

    #[test]
    fn test_is_valid_iface_name_win() {
        assert!(is_valid_iface_name("以太网"));
        assert!(is_valid_iface_name("WLAN 2"));
        assert!(is_valid_iface_name("utun9"));
        assert!(!is_valid_iface_name(""));
        assert!(!is_valid_iface_name("  WLAN"));
        assert!(!is_valid_iface_name("WLAN\nevil"));
    }
}
