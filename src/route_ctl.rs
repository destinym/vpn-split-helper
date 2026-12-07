use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

const RESOLVER_DIR: &str = "/etc/resolver";
const RESOLVER_MARKER: &str = "# managed by chnroute-gui";

const PF_ROUTE: i32 = 17;
const SOCK_RAW: i32 = 3;
const AF_INET: u8 = 2;
const AF_LINK: u8 = 18;

const RTM_VERSION: u8 = 5;
const RTM_ADD: u8 = 1;
const RTM_DELETE: u8 = 2;
const RTM_CHANGE: u8 = 3;
const RTM_NEWADDR: u8 = 12;
const RTM_DELADDR: u8 = 13;
const RTM_IFINFO: u8 = 14;

const POLLIN: i16 = 0x1;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const O_NONBLOCK: i32 = 0x4;

const RTA_DST: i32 = 0x1;
const RTA_GATEWAY: i32 = 0x2;
const RTA_NETMASK: i32 = 0x4;

const RTF_UP: i32 = 0x1;
const RTF_GATEWAY: i32 = 0x2;
const RTF_HOST: i32 = 0x4;
const RTF_STATIC: i32 = 0x800;

const SOL_SOCKET: i32 = 0xffff;
const SO_USELOOPBACK: i32 = 0x40;
const SHUT_RD: i32 = 0;

const EPERM: i32 = 1;
const ESRCH: i32 = 3;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const EAGAIN: i32 = 35;
const ENOBUFS: i32 = 55;

#[repr(C)]
#[derive(Clone, Copy)]
struct RtMetrics {
    rmx_locks: u32,
    rmx_mtu: u32,
    rmx_hopcount: u32,
    rmx_expire: i32,
    rmx_recvpipe: u32,
    rmx_sendpipe: u32,
    rmx_ssthresh: u32,
    rmx_rtt: u32,
    rmx_rttvar: u32,
    rmx_pksent: u32,
    rmx_state: u32,
    rmx_filler: [u32; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RtMsghdr {
    rtm_msglen: u16,
    rtm_version: u8,
    rtm_type: u8,
    rtm_index: u16,
    _pad: u16,
    rtm_flags: i32,
    rtm_addrs: i32,
    rtm_pid: i32,
    rtm_seq: i32,
    rtm_errno: i32,
    rtm_use: i32,
    rtm_inits: u32,
    rtm_rmx: RtMetrics,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
    sin_len: u8,
    sin_family: u8,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrDl {
    sdl_len: u8,
    sdl_family: u8,
    sdl_index: u16,
    sdl_type: u8,
    sdl_nlen: u8,
    sdl_alen: u8,
    sdl_slen: u8,
    sdl_data: [u8; 12],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

const _: () = {
    assert!(size_of::<RtMetrics>() == 56);
    assert!(size_of::<RtMsghdr>() == 92);
    assert!(size_of::<SockAddrIn>() == 16);
    assert!(size_of::<SockAddrDl>() == 20);
    assert!(size_of::<PollFd>() == 8);
};

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn setsockopt(
        socket: i32,
        level: i32,
        option_name: i32,
        option_value: *const core::ffi::c_void,
        option_len: u32,
    ) -> i32;
    fn shutdown(socket: i32, how: i32) -> i32;
    fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
    fn poll(fds: *mut PollFd, nfds: u32, timeout: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn getpid() -> i32;
    fn if_nametoindex(ifname: *const core::ffi::c_char) -> u32;
    fn __error() -> *mut i32;
}

#[inline]
fn last_errno() -> i32 {
    unsafe { *__error() }
}

fn make_sockaddr_in(ip: Ipv4Addr) -> SockAddrIn {
    SockAddrIn {
        sin_len: size_of::<SockAddrIn>() as u8,
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: ip.octets(),
        sin_zero: [0; 8],
    }
}

fn make_sockaddr_dl(if_index: u16) -> SockAddrDl {
    SockAddrDl {
        sdl_len: size_of::<SockAddrDl>() as u8,
        sdl_family: AF_LINK,
        sdl_index: if_index,
        sdl_type: 0,
        sdl_nlen: 0,
        sdl_alen: 0,
        sdl_slen: 0,
        sdl_data: [0; 12],
    }
}

fn resolve_if_index(iface: &str) -> Option<u16> {
    let c_name = CString::new(iface).ok()?;
    let idx = unsafe { if_nametoindex(c_name.as_ptr()) };
    if idx == 0 || idx > u16::MAX as u32 {
        None
    } else {
        Some(idx as u16)
    }
}

fn prefix_to_mask(prefix: u32) -> Ipv4Addr {
    let mask: u32 = if prefix == 0 {
        0
    } else if prefix >= 32 {
        !0u32
    } else {
        !0u32 << (32 - prefix)
    };
    Ipv4Addr::from(mask)
}

fn parse_cidr(cidr: &str) -> Option<(Ipv4Addr, u32)> {
    let s = cidr.trim();
    let (ip_str, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip, p.parse::<u32>().ok()?),
        None => (s, 32),
    };
    if prefix > 32 {
        return None;
    }
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let mask = prefix_to_mask(prefix);
    let net_ip = Ipv4Addr::from(u32::from(ip) & u32::from(mask));
    Some((net_ip, prefix))
}

struct RouteSocket {
    fd: i32,
    pid: i32,
    seq: i32,
}

impl RouteSocket {
    fn open() -> Result<Self, String> {
        let fd = unsafe { socket(PF_ROUTE, SOCK_RAW, AF_INET as i32) };
        if fd < 0 {
            let err = io::Error::from_raw_os_error(last_errno());
            return Err(format!("打开 PF_ROUTE socket 失败：{}", err));
        }

        // Disable loopback copies of our own route messages to avoid ENOBUFS and extra kernel work.
        let disable: i32 = 0;
        unsafe {
            let _ = setsockopt(
                fd,
                SOL_SOCKET,
                SO_USELOOPBACK,
                (&disable as *const i32).cast(),
                size_of::<i32>() as u32,
            );
            let _ = shutdown(fd, SHUT_RD);
        }

        let pid = unsafe { getpid() };
        Ok(Self { fd, pid, seq: 0 })
    }

    fn next_seq(&mut self) -> i32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn send_msg(
        &mut self,
        msg_type: u8,
        flags: i32,
        addrs: i32,
        saddrs: &[SockAddrIn],
    ) -> Result<(), i32> {
        let hdr_len = size_of::<RtMsghdr>();
        let sa_len = size_of::<SockAddrIn>();
        let total_len = hdr_len + saddrs.len() * sa_len;

        let mut buf = [0u8; size_of::<RtMsghdr>() + 3 * size_of::<SockAddrIn>()];
        let mut hdr: RtMsghdr = unsafe { zeroed() };
        hdr.rtm_msglen = total_len as u16;
        hdr.rtm_version = RTM_VERSION;
        hdr.rtm_type = msg_type;
        hdr.rtm_flags = flags;
        hdr.rtm_addrs = addrs;
        hdr.rtm_pid = self.pid;
        hdr.rtm_seq = self.next_seq();

        unsafe {
            std::ptr::copy_nonoverlapping(
                (&hdr as *const RtMsghdr).cast::<u8>(),
                buf.as_mut_ptr(),
                hdr_len,
            );
            for (i, sa) in saddrs.iter().enumerate() {
                std::ptr::copy_nonoverlapping(
                    (sa as *const SockAddrIn).cast::<u8>(),
                    buf.as_mut_ptr().add(hdr_len + i * sa_len),
                    sa_len,
                );
            }
        }

        for attempt in 0..4 {
            let n = unsafe { write(self.fd, buf.as_ptr().cast(), total_len) };
            if n >= 0 {
                return Ok(());
            }
            let err = last_errno();
            if (err == ENOBUFS || err == EAGAIN) && attempt < 3 {
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            return Err(err);
        }
        Err(ENOBUFS)
    }

    fn delete_route(&mut self, dst: Ipv4Addr, prefix: u32) -> Result<(), i32> {
        let dst_sa = make_sockaddr_in(dst);
        let res = if prefix == 32 {
            self.send_msg(RTM_DELETE, RTF_HOST, RTA_DST, &[dst_sa])
        } else {
            let mask_sa = make_sockaddr_in(prefix_to_mask(prefix));
            self.send_msg(RTM_DELETE, 0, RTA_DST | RTA_NETMASK, &[dst_sa, mask_sa])
        };
        match res {
            Ok(()) | Err(ESRCH) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn add_or_change_route(
        &mut self,
        dst: Ipv4Addr,
        prefix: u32,
        gw: Ipv4Addr,
    ) -> Result<(), i32> {
        let dst_sa = make_sockaddr_in(dst);
        let gw_sa = make_sockaddr_in(gw);

        if prefix == 32 {
            // Keep behavior consistent with previous script: remove stale host route first.
            let _ = self.delete_route(dst, 32);
            let flags = RTF_UP | RTF_GATEWAY | RTF_HOST | RTF_STATIC;
            let addrs = RTA_DST | RTA_GATEWAY;
            match self.send_msg(RTM_ADD, flags, addrs, &[dst_sa, gw_sa]) {
                Ok(()) => Ok(()),
                Err(EEXIST) => self.send_msg(RTM_CHANGE, flags, addrs, &[dst_sa, gw_sa]),
                Err(e) => Err(e),
            }
        } else {
            let mask_sa = make_sockaddr_in(prefix_to_mask(prefix));
            let flags = RTF_UP | RTF_GATEWAY | RTF_STATIC;
            let addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
            match self.send_msg(RTM_ADD, flags, addrs, &[dst_sa, gw_sa, mask_sa]) {
                Ok(()) => Ok(()),
                Err(EEXIST) => match self.send_msg(RTM_CHANGE, flags, addrs, &[dst_sa, gw_sa, mask_sa]) {
                    Ok(()) => Ok(()),
                    Err(_) => {
                        let _ = self.delete_route(dst, prefix);
                        self.send_msg(RTM_ADD, flags, addrs, &[dst_sa, gw_sa, mask_sa])
                    }
                },
                Err(e) => Err(e),
            }
        }
    }

    fn send_if_msg(
        &mut self,
        msg_type: u8,
        flags: i32,
        addrs: i32,
        dst_sa: &SockAddrIn,
        dl_sa: &SockAddrDl,
        mask_sa: Option<&SockAddrIn>,
    ) -> Result<(), i32> {
        let hdr_len = size_of::<RtMsghdr>();
        let in_len = size_of::<SockAddrIn>();
        let dl_len = size_of::<SockAddrDl>();
        let total_len = hdr_len + in_len + dl_len + if mask_sa.is_some() { in_len } else { 0 };

        let mut buf = [0u8; size_of::<RtMsghdr>() + 2 * size_of::<SockAddrIn>() + size_of::<SockAddrDl>()];
        let mut hdr: RtMsghdr = unsafe { zeroed() };
        hdr.rtm_msglen = total_len as u16;
        hdr.rtm_version = RTM_VERSION;
        hdr.rtm_type = msg_type;
        hdr.rtm_flags = flags;
        hdr.rtm_addrs = addrs;
        hdr.rtm_pid = self.pid;
        hdr.rtm_seq = self.next_seq();

        unsafe {
            let mut offset = 0usize;
            std::ptr::copy_nonoverlapping(
                (&hdr as *const RtMsghdr).cast::<u8>(),
                buf.as_mut_ptr().add(offset),
                hdr_len,
            );
            offset += hdr_len;
            std::ptr::copy_nonoverlapping(
                (dst_sa as *const SockAddrIn).cast::<u8>(),
                buf.as_mut_ptr().add(offset),
                in_len,
            );
            offset += in_len;
            std::ptr::copy_nonoverlapping(
                (dl_sa as *const SockAddrDl).cast::<u8>(),
                buf.as_mut_ptr().add(offset),
                dl_len,
            );
            offset += dl_len;
            if let Some(m) = mask_sa {
                std::ptr::copy_nonoverlapping(
                    (m as *const SockAddrIn).cast::<u8>(),
                    buf.as_mut_ptr().add(offset),
                    in_len,
                );
            }
        }

        for attempt in 0..4 {
            let n = unsafe { write(self.fd, buf.as_ptr().cast(), total_len) };
            if n >= 0 {
                return Ok(());
            }
            let err = last_errno();
            if (err == ENOBUFS || err == EAGAIN) && attempt < 3 {
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            return Err(err);
        }
        Err(ENOBUFS)
    }

    fn add_or_change_iface_route(
        &mut self,
        dst: Ipv4Addr,
        prefix: u32,
        if_index: u16,
    ) -> Result<(), i32> {
        let dst_sa = make_sockaddr_in(dst);
        let dl_sa = make_sockaddr_dl(if_index);
        if prefix == 32 {
            let _ = self.delete_route(dst, 32);
            let flags = RTF_UP | RTF_HOST | RTF_STATIC;
            let addrs = RTA_DST | RTA_GATEWAY;
            match self.send_if_msg(RTM_ADD, flags, addrs, &dst_sa, &dl_sa, None) {
                Ok(()) => Ok(()),
                Err(EEXIST) => self.send_if_msg(RTM_CHANGE, flags, addrs, &dst_sa, &dl_sa, None),
                Err(e) => Err(e),
            }
        } else {
            let mask_sa = make_sockaddr_in(prefix_to_mask(prefix));
            let flags = RTF_UP | RTF_STATIC;
            let addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
            match self.send_if_msg(RTM_ADD, flags, addrs, &dst_sa, &dl_sa, Some(&mask_sa)) {
                Ok(()) => Ok(()),
                Err(EEXIST) => {
                    self.send_if_msg(RTM_CHANGE, flags, addrs, &dst_sa, &dl_sa, Some(&mask_sa))
                }
                Err(e) => Err(e),
            }
        }
    }
}

impl Drop for RouteSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                let _ = close(self.fd);
            }
        }
    }
}

fn is_valid_resolver_domain(domain: &str) -> bool {
    if domain.is_empty()
        || domain.len() > 253
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

fn write_resolver_file(domain: &str, nameservers: &[Ipv4Addr]) -> Result<(), i32> {
    if !is_valid_resolver_domain(domain) || nameservers.is_empty() {
        return Ok(());
    }
    let dir = Path::new(RESOLVER_DIR);
    if !dir.exists() {
        fs::create_dir_all(dir).map_err(|e| e.raw_os_error().unwrap_or(EACCES))?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
    }
    let mut body = String::from(RESOLVER_MARKER);
    body.push('\n');
    for ns in nameservers {
        body.push_str("nameserver ");
        body.push_str(&ns.to_string());
        body.push('\n');
    }
    let file_path = dir.join(domain);
    fs::write(&file_path, body).map_err(|e| e.raw_os_error().unwrap_or(EACCES))?;
    let _ = fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644));
    Ok(())
}

fn prune_managed_resolvers(keep: &HashSet<String>) -> Result<usize, i32> {
    let dir = Path::new(RESOLVER_DIR);
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(0);
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if keep.contains(name) {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        if content.starts_with(RESOLVER_MARKER) {
            fs::remove_file(&path).map_err(|e| e.raw_os_error().unwrap_or(EACCES))?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn flush_macos_dns_cache() {
    let _ = Command::new("/usr/bin/dscacheutil")
        .arg("-flushcache")
        .output();
    let _ = Command::new("/usr/bin/killall")
        .args(["-HUP", "mDNSResponder"])
        .output();
}

fn is_fake_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

fn resolve_domain_ipv4_with_dns(domain: &str, nameservers: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    let mut seen = HashSet::new();

    for ns in nameservers {
        let Ok(out) = Command::new("/usr/bin/dig")
            .args([
                &format!("@{}", ns),
                "+short",
                "+time=2",
                "+tries=1",
                "A",
                domain,
            ])
            .output()
        else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Ok(ip) = line.trim().parse::<Ipv4Addr>() {
                if !is_fake_ip(ip) && seen.insert(ip) {
                    ips.push(ip);
                }
            }
        }
        if !ips.is_empty() {
            return ips;
        }
    }

    if let Ok(addrs) = (domain, 443).to_socket_addrs() {
        for addr in addrs {
            if let SocketAddr::V4(v4) = addr {
                let ip = *v4.ip();
                if !is_fake_ip(ip) && seen.insert(ip) {
                    ips.push(ip);
                }
            }
        }
    }
    ips
}

pub fn apply_route_batch_file(path: &Path) -> Result<String, String> {
    let content =
        fs::read_to_string(path).map_err(|e| format!("读取路由批次文件失败：{}", e))?;
    apply_route_batch_str(&content)
}

pub fn apply_route_batch_str(content: &str) -> Result<String, String> {
    let mut sock = RouteSocket::open()?;

    let start = Instant::now();
    let mut ops = 0usize;
    let mut succeeded = 0usize;
    let mut ignored_errors = 0usize;
    let mut first_errno: Option<i32> = None;
    let mut dns_changed = false;
    let mut resolved_lines: Vec<String> = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(cmd) = parts.next() else {
            continue;
        };
        if cmd == "resolve-add" {
            let Some(domain) = parts.next() else { continue };
            let Some(gw_str) = parts.next() else { continue };
            if !is_valid_resolver_domain(domain) {
                continue;
            }
            let Ok(gw) = gw_str.parse::<Ipv4Addr>() else {
                continue;
            };
            let nameservers: Vec<Ipv4Addr> = parts
                .filter_map(|s| s.parse::<Ipv4Addr>().ok())
                .collect();
            let ips = resolve_domain_ipv4_with_dns(domain, &nameservers);
            let mut added_ips = Vec::new();
            for ip in ips {
                ops += 1;
                match sock.add_or_change_route(ip, 32, gw) {
                    Ok(()) => {
                        succeeded += 1;
                        added_ips.push(ip.to_string());
                    }
                    Err(errno) => {
                        if errno == EPERM || errno == EACCES {
                            return Err("权限不足，需要管理员权限才能修改系统路由表".to_string());
                        }
                        if first_errno.is_none() {
                            first_errno = Some(errno);
                        }
                        ignored_errors += 1;
                    }
                }
            }
            if !added_ips.is_empty() {
                resolved_lines.push(format!("resolved:{}={}", domain, added_ips.join(",")));
            }
            continue;
        }
        let res = match cmd {
            "del" => {
                let Some(cidr) = parts.next() else { continue };
                let Some((dst, prefix)) = parse_cidr(cidr) else {
                    continue;
                };
                sock.delete_route(dst, prefix)
            }
            "add" => {
                let Some(cidr) = parts.next() else { continue };
                let Some(gw_str) = parts.next() else { continue };
                let Some((dst, prefix)) = parse_cidr(cidr) else {
                    continue;
                };
                let Ok(gw) = gw_str.parse::<Ipv4Addr>() else {
                    continue;
                };
                sock.add_or_change_route(dst, prefix, gw)
            }
            "add-if" => {
                let Some(cidr) = parts.next() else { continue };
                let Some(iface) = parts.next() else { continue };
                let Some((dst, prefix)) = parse_cidr(cidr) else {
                    continue;
                };
                let Some(if_index) = resolve_if_index(iface) else {
                    continue;
                };
                sock.add_or_change_iface_route(dst, prefix, if_index)
            }
            "dns-add" => {
                let Some(domain) = parts.next() else { continue };
                let nameservers: Vec<Ipv4Addr> = parts
                    .filter_map(|s| s.parse::<Ipv4Addr>().ok())
                    .collect();
                if !is_valid_resolver_domain(domain) || nameservers.is_empty() {
                    continue;
                }
                let r = write_resolver_file(domain, &nameservers);
                if r.is_ok() {
                    dns_changed = true;
                }
                r
            }
            "dns-prune" => {
                let keep: HashSet<String> = parts
                    .filter(|d| is_valid_resolver_domain(d))
                    .map(|d| d.to_string())
                    .collect();
                match prune_managed_resolvers(&keep) {
                    Ok(removed) => {
                        if removed > 0 {
                            dns_changed = true;
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            }
            _ => continue,
        };

        ops += 1;
        match res {
            Ok(()) => succeeded += 1,
            Err(errno) => {
                if errno == EPERM || errno == EACCES {
                    return Err("权限不足，需要管理员权限才能修改系统路由表".to_string());
                }
                if first_errno.is_none() {
                    first_errno = Some(errno);
                }
                ignored_errors += 1;
            }
        }
    }

    if dns_changed {
        flush_macos_dns_cache();
    }

    if ops > 0 && succeeded == 0 {
        let os_err = io::Error::from_raw_os_error(first_errno.unwrap_or(0));
        return Err(format!(
            "路由批量操作全部失败（共 {} 条，内核错误：{}）",
            ops, os_err
        ));
    }

    let elapsed_ms = start.elapsed().as_millis();
    let mut out = format!(
        "ops={} ok={} ignored={} elapsed_ms={}",
        ops, succeeded, ignored_errors, elapsed_ms
    );
    for line in resolved_lines {
        out.push('\n');
        out.push_str(&line);
    }
    Ok(out)
}

/// 阻塞监听 macOS PF_ROUTE 内核事件（切网、DHCP 变更、接口上下线、路由变动），
/// 空闲时在内核 poll() 中休眠，0% CPU 占用。
pub struct RouteWatcher {
    fd: i32,
    pid: i32,
}

impl RouteWatcher {
    pub fn open() -> Result<Self, String> {
        let fd = unsafe { socket(PF_ROUTE, SOCK_RAW, 0) };
        if fd < 0 {
            let err = io::Error::from_raw_os_error(last_errno());
            return Err(format!("打开 PF_ROUTE 监听 socket 失败：{}", err));
        }
        unsafe {
            let flags = fcntl(fd, F_GETFL);
            if flags >= 0 {
                let _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
            }
        }
        let pid = unsafe { getpid() };
        Ok(Self { fd, pid })
    }

    /// 阻塞等待内核网络事件，最多等待 `timeout_ms` 毫秒。
    /// 返回 `true` 表示收到了外部网络/路由变更事件，`false` 表示超时兜底唤醒。
    pub fn wait_event(&self, timeout_ms: i32) -> bool {
        let mut pfd = PollFd {
            fd: self.fd,
            events: POLLIN,
            revents: 0,
        };
        let n = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if n <= 0 || (pfd.revents & POLLIN) == 0 {
            return false;
        }
        self.drain_relevant()
    }

    /// 清空当前已排队的内核事件（例如自身批量写路由后调用，避免自触发）。
    pub fn drain(&self) {
        let _ = self.drain_relevant();
    }

    fn drain_relevant(&self) -> bool {
        let mut buf = [0u8; 4096];
        let mut relevant = false;
        loop {
            let n = unsafe { read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let n = n as usize;
            // rt_msghdr 头部前 4 字节为 (msglen: u16, version: u8, type: u8)
            if n >= 4 {
                let msg_type = buf[3];
                let is_self = if n >= 20
                    && matches!(msg_type, RTM_ADD | RTM_DELETE | RTM_CHANGE)
                {
                    let pid = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
                    pid == self.pid
                } else {
                    false
                };
                if !is_self
                    && matches!(
                        msg_type,
                        RTM_NEWADDR | RTM_DELADDR | RTM_IFINFO | RTM_ADD | RTM_DELETE | RTM_CHANGE
                    )
                {
                    relevant = true;
                }
            }
        }
        relevant
    }
}

impl Drop for RouteWatcher {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                let _ = close(self.fd);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prefix_to_mask() {
        assert_eq!(prefix_to_mask(0), Ipv4Addr::new(0, 0, 0, 0));
        assert_eq!(prefix_to_mask(8), Ipv4Addr::new(255, 0, 0, 0));
        assert_eq!(prefix_to_mask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(prefix_to_mask(32), Ipv4Addr::new(255, 255, 255, 255));
    }

    #[test]
    fn test_parse_cidr() {
        assert_eq!(
            parse_cidr("1.0.1.5/24"),
            Some((Ipv4Addr::new(1, 0, 1, 0), 24))
        );
        assert_eq!(
            parse_cidr("114.114.114.114/32"),
            Some((Ipv4Addr::new(114, 114, 114, 114), 32))
        );
        assert_eq!(
            parse_cidr("114.114.114.114"),
            Some((Ipv4Addr::new(114, 114, 114, 114), 32))
        );
        assert_eq!(parse_cidr("bad/24"), None);
        assert_eq!(parse_cidr("1.2.3.4/33"), None);
    }

    #[test]
    fn test_struct_layouts() {
        assert_eq!(size_of::<RtMetrics>(), 56);
        assert_eq!(size_of::<RtMsghdr>(), 92);
        assert_eq!(size_of::<SockAddrIn>(), 16);
    }

    #[test]
    fn test_is_valid_resolver_domain() {
        assert!(is_valid_resolver_domain("hwwt2.com"));
        assert!(is_valid_resolver_domain("sub.hwwt2.com"));
        assert!(!is_valid_resolver_domain(""));
        assert!(!is_valid_resolver_domain("localhost"));
        assert!(!is_valid_resolver_domain("*.hwwt2.com"));
        assert!(!is_valid_resolver_domain("../etc/passwd"));
        assert!(!is_valid_resolver_domain("a/b.com"));
    }
}
