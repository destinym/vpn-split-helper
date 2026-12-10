//! 路由批次执行器（平台无关部分）。
//!
//! 批次文本格式（每行一条指令）：
//! - `del <cidr>`
//! - `add <cidr> <gateway>`
//! - `add-if <cidr> <iface>`（iface 为行内剩余部分，Windows 网卡别名可含空格）
//! - `resolve-add <domain> <gateway> [dns...]`
//! - `dns-add <domain> <dns...>`
//! - `dns-prune [keep-domain...]`
//!
//! 具体的内核操作由平台后端实现：macOS 见 `route_macos.rs`，Windows 见 `route_win.rs`。

use crate::dns;
use crate::fsutil;
use std::collections::HashSet;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
#[path = "route_macos.rs"]
mod sys;
#[cfg(windows)]
#[path = "route_win.rs"]
mod sys;

pub use sys::RouteWatcher;

/// 平台内核路由 / DNS 后端。错误码为平台原生错误码（macOS errno / Windows Win32 错误码）。
pub(crate) trait RouteBackend {
    fn delete_route(&mut self, dst: Ipv4Addr, prefix: u32) -> Result<(), i32>;
    fn add_or_change_route(&mut self, dst: Ipv4Addr, prefix: u32, gw: Ipv4Addr) -> Result<(), i32>;
    /// 网卡不存在时返回 `None`（跳过该条）。
    fn add_or_change_iface_route(
        &mut self,
        dst: Ipv4Addr,
        prefix: u32,
        iface: &str,
    ) -> Option<Result<(), i32>>;
    fn dns_add(&mut self, domain: &str, nameservers: &[Ipv4Addr]) -> Result<(), i32>;
    fn dns_prune(&mut self, keep: &HashSet<String>) -> Result<usize, i32>;
    fn flush_dns(&mut self);
    fn is_permission_error(&self, code: i32) -> bool;
}

pub(crate) fn prefix_to_mask(prefix: u32) -> Ipv4Addr {
    let mask: u32 = if prefix == 0 {
        0
    } else if prefix >= 32 {
        !0u32
    } else {
        !0u32 << (32 - prefix)
    };
    Ipv4Addr::from(mask)
}

pub(crate) fn parse_cidr(cidr: &str) -> Option<(Ipv4Addr, u32)> {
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

pub(crate) fn is_valid_resolver_domain(domain: &str) -> bool {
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

const MAX_RESOLVED_IPS_PER_DOMAIN: usize = 16;

fn is_fake_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

fn is_routable_resolved_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || is_fake_ip(ip)
        || o[0] == 0
        || o[0] >= 240)
}

fn resolve_domain_ipv4_with_dns(domain: &str, nameservers: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    let mut seen = HashSet::new();

    for ns in nameservers {
        for ip in dns::query_a(domain, *ns, Duration::from_secs(2)) {
            if is_routable_resolved_ip(ip) && seen.insert(ip) {
                ips.push(ip);
                if ips.len() >= MAX_RESOLVED_IPS_PER_DOMAIN {
                    return ips;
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
                if is_routable_resolved_ip(ip) && seen.insert(ip) {
                    ips.push(ip);
                    if ips.len() >= MAX_RESOLVED_IPS_PER_DOMAIN {
                        break;
                    }
                }
            }
        }
    }
    ips
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero external dependencies).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut hex = String::with_capacity(64);
    for word in h {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:08x}", word);
    }
    hex
}

pub fn apply_route_batch_file(path: &Path, expected_sha256: &str) -> Result<String, String> {
    let expected = expected_sha256.trim();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("路由批次文件 SHA-256 参数格式无效，已拒绝执行".to_string());
    }
    let mut file = fsutil::open_read_nofollow(path)
        .map_err(|e| format!("读取路由批次文件失败：{}", e))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("读取路由批次文件失败：{}", e))?;
    let actual = sha256_hex(&bytes);
    if !actual.eq_ignore_ascii_case(expected) {
        return Err("路由批次文件完整性校验失败（可能已被篡改），已拒绝执行".to_string());
    }
    let content =
        String::from_utf8(bytes).map_err(|e| format!("路由批次文件编码无效：{}", e))?;
    apply_route_batch_str(&content)
}

pub fn apply_route_batch_str(content: &str) -> Result<String, String> {
    let mut backend = sys::open_backend()?;
    apply_route_batch_with(&mut backend, content)
}

const PERM_ERR: &str = "权限不足，需要管理员权限才能修改系统路由表";

pub(crate) fn apply_route_batch_with<B: RouteBackend>(
    sock: &mut B,
    content: &str,
) -> Result<String, String> {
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
                        if sock.is_permission_error(errno) {
                            return Err(PERM_ERR.to_string());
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
                let rest = line[cmd.len()..].trim_start();
                let Some((cidr, iface)) = rest.split_once(char::is_whitespace) else {
                    continue;
                };
                let iface = iface.trim();
                if iface.is_empty() {
                    continue;
                }
                let Some((dst, prefix)) = parse_cidr(cidr) else {
                    continue;
                };
                match sock.add_or_change_iface_route(dst, prefix, iface) {
                    Some(r) => r,
                    None => continue,
                }
            }
            "dns-add" => {
                let Some(domain) = parts.next() else { continue };
                let nameservers: Vec<Ipv4Addr> = parts
                    .filter_map(|s| s.parse::<Ipv4Addr>().ok())
                    .collect();
                if !is_valid_resolver_domain(domain) || nameservers.is_empty() {
                    continue;
                }
                let r = sock.dns_add(domain, &nameservers);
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
                match sock.dns_prune(&keep) {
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
                if sock.is_permission_error(errno) {
                    return Err(PERM_ERR.to_string());
                }
                if first_errno.is_none() {
                    first_errno = Some(errno);
                }
                ignored_errors += 1;
            }
        }
    }

    if dns_changed {
        sock.flush_dns();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockBackend {
        log: Vec<String>,
        deny: bool,
    }

    impl RouteBackend for MockBackend {
        fn delete_route(&mut self, dst: Ipv4Addr, prefix: u32) -> Result<(), i32> {
            self.log.push(format!("del {}/{}", dst, prefix));
            Ok(())
        }
        fn add_or_change_route(&mut self, dst: Ipv4Addr, prefix: u32, gw: Ipv4Addr) -> Result<(), i32> {
            if self.deny {
                return Err(-1);
            }
            self.log.push(format!("add {}/{} {}", dst, prefix, gw));
            Ok(())
        }
        fn add_or_change_iface_route(
            &mut self,
            dst: Ipv4Addr,
            prefix: u32,
            iface: &str,
        ) -> Option<Result<(), i32>> {
            if iface == "missing" {
                return None;
            }
            self.log.push(format!("add-if {}/{} [{}]", dst, prefix, iface));
            Some(Ok(()))
        }
        fn dns_add(&mut self, domain: &str, ns: &[Ipv4Addr]) -> Result<(), i32> {
            self.log.push(format!("dns-add {} {}", domain, ns.len()));
            Ok(())
        }
        fn dns_prune(&mut self, keep: &HashSet<String>) -> Result<usize, i32> {
            self.log.push(format!("dns-prune {}", keep.len()));
            Ok(1)
        }
        fn flush_dns(&mut self) {
            self.log.push("flush".to_string());
        }
        fn is_permission_error(&self, code: i32) -> bool {
            code == -1
        }
    }

    #[test]
    fn test_batch_dispatch() {
        let mut m = MockBackend::default();
        let batch = "# comment\n\
                     del 1.0.1.0/24\n\
                     add 1.0.1.5/24 192.168.1.1\n\
                     add-if 10.0.0.0/8 以太网 2\n\
                     add-if 10.1.0.0/16 missing\n\
                     add bad 1.1.1.1\n\
                     dns-add corp.local 10.0.0.53\n\
                     dns-add *.bad 10.0.0.53\n\
                     dns-prune corp.local\n";
        let out = apply_route_batch_with(&mut m, batch).unwrap();
        assert!(out.starts_with("ops=5 ok=5 ignored=0"), "{}", out);
        assert_eq!(
            m.log,
            vec![
                "del 1.0.1.0/24",
                "add 1.0.1.0/24 192.168.1.1",
                "add-if 10.0.0.0/8 [以太网 2]",
                "dns-add corp.local 1",
                "dns-prune 1",
                "flush",
            ]
        );
    }

    #[test]
    fn test_batch_permission_denied() {
        let mut m = MockBackend { deny: true, ..Default::default() };
        let err = apply_route_batch_with(&mut m, "add 1.0.1.0/24 192.168.1.1\n").unwrap_err();
        assert_eq!(err, PERM_ERR);
    }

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
    fn test_is_valid_resolver_domain() {
        assert!(is_valid_resolver_domain("hwwt2.com"));
        assert!(is_valid_resolver_domain("sub.hwwt2.com"));
        assert!(!is_valid_resolver_domain(""));
        assert!(!is_valid_resolver_domain("localhost"));
        assert!(!is_valid_resolver_domain("*.hwwt2.com"));
        assert!(!is_valid_resolver_domain("../etc/passwd"));
        assert!(!is_valid_resolver_domain("a/b.com"));
    }

    #[test]
    fn test_sha256_hex() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_is_routable_resolved_ip() {
        assert!(is_routable_resolved_ip(Ipv4Addr::new(114, 114, 114, 114)));
        assert!(is_routable_resolved_ip(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(!is_routable_resolved_ip(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_routable_resolved_ip(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(!is_routable_resolved_ip(Ipv4Addr::new(169, 254, 1, 1)));
        assert!(!is_routable_resolved_ip(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!is_routable_resolved_ip(Ipv4Addr::new(255, 255, 255, 255)));
        assert!(!is_routable_resolved_ip(Ipv4Addr::new(198, 18, 0, 1)));
    }

    #[test]
    fn test_apply_route_batch_file_rejects_bad_sha() {
        let err = apply_route_batch_file(Path::new("/nonexistent"), "not-a-sha").unwrap_err();
        assert!(err.contains("SHA-256"));
    }
}
