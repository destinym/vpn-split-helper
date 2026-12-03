use std::collections::HashSet;
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CHNROUTE_SOURCES: &[(&str, &str)] = &[
    (
        "17mon/china_ip_list",
        "https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt",
    ),
    (
        "misakaio/chnroutes2",
        "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt",
    ),
    (
        "gaoyifan/china-operator-ip",
        "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt",
    ),
];

pub struct AppPaths {
    pub data_dir: PathBuf,
    pub chnroute_file: PathBuf,
    pub state_file: PathBuf,
    pub custom_file: PathBuf,
    pub targets_file: PathBuf,
}

const DEFAULT_TEST_TARGETS: &[&str] = &[
    "baidu.com",
    "qq.com",
    "aliyun.com",
    "google.com",
    "youtube.com",
    "github.com",
];

impl AppPaths {
    pub fn init() -> Self {
        let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let data_dir = PathBuf::from(home).join(".chnroute-gui");
        let _ = fs::create_dir_all(&data_dir);
        let chnroute_file = data_dir.join("chnroute.txt");

        if !chnroute_file.exists() {
            let candidates = [
                env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join("data/chnroute.txt"))),
                Some(PathBuf::from("data/chnroute.txt")),
                Some(PathBuf::from("../chnroute-gui/data/chnroute.txt")),
            ];
            for cand in candidates.into_iter().flatten() {
                if cand.exists() {
                    let _ = fs::copy(&cand, &chnroute_file);
                    break;
                }
            }
        }

        Self {
            chnroute_file,
            state_file: data_dir.join("state.txt"),
            custom_file: data_dir.join("custom_routes.txt"),
            targets_file: data_dir.join("test_targets.txt"),
            data_dir,
        }
    }
}

#[derive(Clone)]
struct PhysInterface {
    device: String,
    name: String,
    ip: String,
    gateway: String,
}

struct VpnStatus {
    active: bool,
    interfaces: Vec<String>,
    default_interface: String,
    default_gateway: String,
}

struct SavedState {
    gateway: String,
    count: usize,
    sample_cidr: String,
    enabled_at: String,
    routes: Vec<String>,
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn json_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(","))
}

pub fn extract_json_string(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = body.find(&pat)?;
    let rest = &body[idx + pat.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    if !rest.starts_with('"') {
        return None;
    }
    let mut chars = rest[1..].chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        if c == '"' {
            return Some(out);
        }
        if c == '\\' {
            if let Some(esc) = chars.next() {
                match esc {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    other => out.push(other),
                }
            }
        } else {
            out.push(c);
        }
    }
    None
}

pub fn extract_json_string_array(body: &str, key: &str) -> Option<Vec<String>> {
    let pat = format!("\"{}\"", key);
    let idx = body.find(&pat)?;
    let rest = &body[idx + pat.len()..];
    let colon = rest.find(':')?;
    let rest = rest[colon + 1..].trim_start();
    if !rest.starts_with('[') {
        return None;
    }
    let mut chars = rest[1..].chars().peekable();
    let mut items = Vec::new();
    while let Some(&c) = chars.peek() {
        match c {
            ']' => return Some(items),
            '"' => {
                chars.next();
                let mut s = String::new();
                while let Some(ch) = chars.next() {
                    if ch == '"' {
                        break;
                    }
                    if ch == '\\' {
                        if let Some(esc) = chars.next() {
                            match esc {
                                'n' => s.push('\n'),
                                'r' => s.push('\r'),
                                't' => s.push('\t'),
                                '"' => s.push('"'),
                                '\\' => s.push('\\'),
                                other => s.push(other),
                            }
                        }
                    } else {
                        s.push(ch);
                    }
                }
                items.push(s);
            }
            _ => {
                chars.next();
            }
        }
    }
    None
}

fn normalize_cidr(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let (ip_str, prefix) = match s.split_once('/') {
        Some((ip, p)) => {
            let plen: u32 = p.parse().ok()?;
            if plen > 32 {
                return None;
            }
            (ip, plen)
        }
        None => (s, 32),
    };
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let mask: u32 = if prefix == 0 {
        0
    } else {
        !0u32 << (32 - prefix)
    };
    let net_u32 = u32::from(ip) & mask;
    let net_ip = Ipv4Addr::from(net_u32);
    Some(format!("{}/{}", net_ip, prefix))
}

fn parse_valid_cidrs<I, S>(lines: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in lines {
        if let Some(norm) = normalize_cidr(line.as_ref()) {
            if seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
    }
    out
}

fn normalize_domain(raw: &str) -> Option<String> {
    let s = clean_target(raw)?;
    if s.parse::<Ipv4Addr>().is_ok() || !s.contains('.') {
        return None;
    }
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return None;
    }
    if s.split('.').any(|label| {
        label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) {
        return None;
    }
    Some(s)
}

fn normalize_custom_entry(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    if let Some(cidr) = normalize_cidr(s) {
        return Some(cidr);
    }
    normalize_domain(s)
}

fn parse_custom_entries<I, S>(lines: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in lines {
        if let Some(norm) = normalize_custom_entry(line.as_ref()) {
            if seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
    }
    out
}

fn load_custom_entries(path: &Path) -> Vec<String> {
    match fs::read_to_string(path) {
        Ok(content) => parse_custom_entries(content.lines()),
        Err(_) => Vec::new(),
    }
}

fn resolve_custom_entries_to_cidrs(entries: &[String]) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut cidrs = Vec::new();
    let mut resolved_notes = Vec::new();
    let mut failed_domains = Vec::new();

    for entry in entries {
        if let Some(cidr) = normalize_cidr(entry) {
            cidrs.push(cidr);
            continue;
        }
        if let Ok(addrs) = (entry.as_str(), 443).to_socket_addrs() {
            let mut ips = Vec::new();
            let mut seen_ip = HashSet::new();
            for addr in addrs {
                if let SocketAddr::V4(v4) = addr {
                    let ip_s = v4.ip().to_string();
                    if seen_ip.insert(ip_s.clone()) {
                        cidrs.push(format!("{}/32", ip_s));
                        ips.push(ip_s);
                    }
                }
            }
            if !ips.is_empty() {
                resolved_notes.push(format!("{} → {}", entry, ips.join(", ")));
            } else {
                failed_domains.push(entry.clone());
            }
        } else {
            failed_domains.push(entry.clone());
        }
    }
    (cidrs, resolved_notes, failed_domains)
}

fn load_lines_file(path: &Path) -> Vec<String> {
    match fs::read_to_string(path) {
        Ok(content) => parse_valid_cidrs(content.lines()),
        Err(_) => Vec::new(),
    }
}

pub fn save_custom_routes(paths: &AppPaths, routes: &[String]) -> Vec<String> {
    let valid = parse_custom_entries(routes);
    let _ = fs::write(&paths.custom_file, valid.join("\n"));
    valid
}

fn clean_target(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_string();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest.to_string();
    } else if let Some(rest) = s.strip_prefix("http://") {
        s = rest.to_string();
    }
    if let Some((host, _)) = s.split_once('/') {
        s = host.to_string();
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }
    let s = s.trim().to_lowercase();
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    Some(s)
}

pub fn load_test_targets(paths: &AppPaths) -> Vec<String> {
    if let Ok(content) = fs::read_to_string(&paths.targets_file) {
        let mut seen = HashSet::new();
        let mut list = Vec::new();
        for line in content.lines() {
            if let Some(t) = clean_target(line) {
                if seen.insert(t.clone()) {
                    list.push(t);
                }
            }
        }
        return list;
    }
    DEFAULT_TEST_TARGETS.iter().map(|s| s.to_string()).collect()
}

pub fn save_test_targets(paths: &AppPaths, targets: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut valid = Vec::new();
    for raw in targets {
        if let Some(t) = clean_target(raw) {
            if seen.insert(t.clone()) {
                valid.push(t);
            }
        }
    }
    let _ = fs::write(&paths.targets_file, valid.join("\n"));
    valid
}

fn load_state(paths: &AppPaths) -> Option<SavedState> {
    let content = fs::read_to_string(&paths.state_file).ok()?;
    let mut lines = content.lines();
    let gateway = lines.next()?.trim().to_string();
    let enabled_at = lines.next()?.trim().to_string();
    let sample_cidr = lines.next()?.trim().to_string();
    let routes: Vec<String> = parse_valid_cidrs(lines);
    if gateway.is_empty() || routes.is_empty() {
        return None;
    }
    Some(SavedState {
        gateway,
        count: routes.len(),
        sample_cidr,
        enabled_at,
        routes,
    })
}

fn save_state(paths: &AppPaths, state: Option<&SavedState>) {
    match state {
        None => {
            let _ = fs::remove_file(&paths.state_file);
        }
        Some(st) => {
            let mut buf = String::new();
            buf.push_str(&st.gateway);
            buf.push('\n');
            buf.push_str(&st.enabled_at);
            buf.push('\n');
            buf.push_str(&st.sample_cidr);
            buf.push('\n');
            for r in &st.routes {
                buf.push_str(r);
                buf.push('\n');
            }
            let _ = fs::write(&paths.state_file, buf);
        }
    }
}

fn format_timestamp_now() -> String {
    Command::new("/bin/date")
        .arg("+%Y-%m-%d %H:%M:%S")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "未知".to_string())
}

fn format_file_mtime(path: &Path) -> String {
    let secs = fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    let Some(secs) = secs else {
        return String::new();
    };
    Command::new("/bin/date")
        .args(["-r", &secs.to_string(), "+%Y-%m-%d %H:%M:%S"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn get_physical_interfaces() -> Vec<PhysInterface> {
    let mut result = Vec::new();
    let out = match Command::new("/usr/sbin/networksetup")
        .arg("-listallhardwareports")
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        _ => return result,
    };

    for block in out.split("\n\n") {
        let mut port_name = String::new();
        let mut device = String::new();
        for line in block.lines() {
            if let Some(v) = line.strip_prefix("Hardware Port:") {
                port_name = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("Device:") {
                device = v.trim().to_string();
            }
        }
        if device.is_empty() {
            continue;
        }
        let router = Command::new("/usr/sbin/ipconfig")
            .args(["getoption", &device, "router"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();

        if router.parse::<Ipv4Addr>().is_err() {
            continue;
        }

        let ip = Command::new("/usr/sbin/ipconfig")
            .args(["getifaddr", &device])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default();

        result.push(PhysInterface {
            name: if port_name.is_empty() {
                device.clone()
            } else {
                port_name
            },
            device,
            ip,
            gateway: router,
        });
    }
    result
}

fn detect_vpn_status() -> VpnStatus {
    let mut vpn_ifaces = Vec::new();
    let mut default_iface = String::new();
    let mut default_gw = String::new();

    if let Ok(out) = Command::new("/usr/sbin/netstat")
        .args(["-rn", "-f", "inet"])
        .output()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                continue;
            }
            let (dest, gw, iface) = (parts[0], parts[1], parts[3]);
            if dest == "default" && default_iface.is_empty() {
                default_iface = iface.to_string();
                default_gw = gw.to_string();
            }
            if matches!(dest, "default" | "0/1" | "128.0/1" | "0.0.0.0/1" | "128.0.0.0/1")
                && (iface.starts_with("utun")
                    || iface.starts_with("ppp")
                    || iface.starts_with("ipsec")
                    || iface.starts_with("tun"))
            {
                let s = iface.to_string();
                if !vpn_ifaces.contains(&s) {
                    vpn_ifaces.push(s);
                }
            }
        }
    }

    VpnStatus {
        active: !vpn_ifaces.is_empty(),
        interfaces: vpn_ifaces,
        default_interface: default_iface,
        default_gateway: default_gw,
    }
}

fn check_route_active(sample_cidr: &str, expected_gw: &str) -> bool {
    let Some((ip_str, _)) = sample_cidr.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
        return false;
    };
    let test_ip = Ipv4Addr::from(u32::from(ip).saturating_add(1)).to_string();
    let Ok(out) = Command::new("/sbin/route")
        .args(["-n", "get", &test_ip])
        .output()
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(gw) = line.trim().strip_prefix("gateway:") {
            return gw.trim() == expected_gw;
        }
    }
    false
}

fn run_admin_script(script_body: &str) -> Result<String, String> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = env::temp_dir().join(format!("chnroute_rs_{}.sh", ts));
    let full_script = format!("#!/bin/bash\n{}", script_body);

    fs::write(&tmp_path, full_script).map_err(|e| format!("写入临时脚本失败：{}", e))?;
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o700));

    let osa_cmd = format!(
        "do shell script \"/bin/bash {}\" with administrator privileges",
        tmp_path.display()
    );
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", &osa_cmd])
        .output();

    let _ = fs::remove_file(&tmp_path);

    match output {
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).trim().to_string()),
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
            if err.contains("User canceled") || err.contains("-128") {
                Err("你取消了管理员密码授权".to_string())
            } else if err.is_empty() {
                Err("执行失败".to_string())
            } else {
                Err(err)
            }
        }
        Err(e) => Err(format!("调用 osascript 失败：{}", e)),
    }
}

pub fn build_status_json(paths: &AppPaths) -> String {
    let interfaces = get_physical_interfaces();
    let detected_gw = interfaces
        .first()
        .map(|i| i.gateway.clone())
        .unwrap_or_default();
    let vpn = detect_vpn_status();

    let chnroutes = load_lines_file(&paths.chnroute_file);
    let custom_routes = load_custom_entries(&paths.custom_file);
    let test_targets = load_test_targets(paths);
    let updated_at = format_file_mtime(&paths.chnroute_file);

    let mut enabled = false;
    let mut gateway_mismatch = false;
    let mut active_gateway = String::new();
    let mut active_count = 0usize;
    let mut enabled_at = String::new();

    if let Some(st) = load_state(paths) {
        let sample = if st.sample_cidr.is_empty() {
            chnroutes
                .first()
                .cloned()
                .unwrap_or_else(|| "1.0.1.0/24".to_string())
        } else {
            st.sample_cidr.clone()
        };
        if check_route_active(&sample, &st.gateway) {
            enabled = true;
            if !detected_gw.is_empty() && detected_gw != st.gateway {
                gateway_mismatch = true;
            }
            active_gateway = st.gateway;
            active_count = st.count;
            enabled_at = st.enabled_at;
        } else {
            save_state(paths, None);
        }
    }

    let ifaces_json: Vec<String> = interfaces
        .iter()
        .map(|i| {
            format!(
                "{{\"device\":{},\"name\":{},\"ip\":{},\"gateway\":{}}}",
                json_escape(&i.device),
                json_escape(&i.name),
                json_escape(&i.ip),
                json_escape(&i.gateway)
            )
        })
        .collect();

    format!(
        "{{\"enabled\":{},\"gateway_mismatch\":{},\"active_gateway\":{},\"active_count\":{},\"enabled_at\":{},\"interfaces\":[{}],\"detected_gateway\":{},\"vpn\":{{\"active\":{},\"interfaces\":{},\"default_interface\":{},\"default_gateway\":{}}},\"chnroute_count\":{},\"chnroute_updated_at\":{},\"custom_routes\":{},\"test_targets\":{},\"data_dir\":{}}}",
        enabled,
        gateway_mismatch,
        json_escape(&active_gateway),
        active_count,
        json_escape(&enabled_at),
        ifaces_json.join(","),
        json_escape(&detected_gw),
        vpn.active,
        json_string_array(&vpn.interfaces),
        json_escape(&vpn.default_interface),
        json_escape(&vpn.default_gateway),
        chnroutes.len(),
        json_escape(&updated_at),
        json_string_array(&custom_routes),
        json_string_array(&test_targets),
        json_escape(&paths.data_dir.display().to_string())
    )
}

pub fn enable_split(
    paths: &AppPaths,
    gateway: &str,
    custom_routes_opt: Option<Vec<String>>,
) -> Result<String, String> {
    let gw_ip: Ipv4Addr = gateway
        .trim()
        .parse()
        .map_err(|_| format!("网关地址格式不正确：{}", gateway))?;
    let gw = gw_ip.to_string();

    let chnroutes = load_lines_file(&paths.chnroute_file);
    if chnroutes.is_empty() {
        return Err("本地没有国内 IP 清单，请先点击「在线更新规则库」".to_string());
    }

    let custom = match custom_routes_opt {
        Some(list) => save_custom_routes(paths, &list),
        None => load_custom_entries(&paths.custom_file),
    };
    let (custom_cidrs, resolved_notes, failed_domains) = resolve_custom_entries_to_cidrs(&custom);

    let all_routes = parse_valid_cidrs(chnroutes.into_iter().chain(custom_cidrs));
    if all_routes.is_empty() {
        return Err("没有可写入的有效网段".to_string());
    }

    let mut script = String::with_capacity(all_routes.len() * 110);
    if let Some(old) = load_state(paths) {
        if old.gateway != gw {
            for cidr in &old.routes {
                if let Some(host_ip) = cidr.strip_suffix("/32") {
                    script.push_str(&format!(
                        "/sbin/route -n delete -host {} >/dev/null 2>&1 || true\n",
                        host_ip
                    ));
                } else {
                    script.push_str(&format!(
                        "/sbin/route -n delete -net {} >/dev/null 2>&1 || true\n",
                        cidr
                    ));
                }
            }
        }
    }

    for cidr in &all_routes {
        if let Some(host_ip) = cidr.strip_suffix("/32") {
            script.push_str(&format!(
                "/sbin/route -n delete -host {} >/dev/null 2>&1 || true\n/sbin/route -n add -host {} {} >/dev/null 2>&1 || /sbin/route -n change -host {} {} >/dev/null 2>&1 || true\n",
                host_ip, host_ip, gw, host_ip, gw
            ));
        } else {
            script.push_str(&format!(
                "/sbin/route -n add -net {} {} >/dev/null 2>&1 || /sbin/route -n change -net {} {} >/dev/null 2>&1 || true\n",
                cidr, gw, cidr, gw
            ));
        }
    }

    run_admin_script(&script)?;

    let st = SavedState {
        gateway: gw.clone(),
        count: all_routes.len(),
        sample_cidr: all_routes[0].clone(),
        enabled_at: format_timestamp_now(),
        routes: all_routes,
    };
    save_state(paths, Some(&st));

    let mut msg = format!("已成功写入 {} 条直连路由（网关：{}）", st.count, gw);
    if !resolved_notes.is_empty() {
        msg.push_str(&format!("；自定义域名直连：{}", resolved_notes.join("、")));
    }
    if !failed_domains.is_empty() {
        msg.push_str(&format!("；以下域名暂未解析到 IPv4：{}", failed_domains.join("、")));
    }
    Ok(msg)
}

pub fn disable_split(paths: &AppPaths) -> Result<String, String> {
    let routes = match load_state(paths) {
        Some(st) => st.routes,
        None => {
            let chn = load_lines_file(&paths.chnroute_file);
            let custom = load_custom_entries(&paths.custom_file);
            let (custom_cidrs, _, _) = resolve_custom_entries_to_cidrs(&custom);
            parse_valid_cidrs(chn.into_iter().chain(custom_cidrs))
        }
    };

    if routes.is_empty() {
        save_state(paths, None);
        return Ok("当前没有需要清理的路由".to_string());
    }

    let mut script = String::with_capacity(routes.len() * 64);
    for cidr in &routes {
        if let Some(host_ip) = cidr.strip_suffix("/32") {
            script.push_str(&format!(
                "/sbin/route -n delete -host {} >/dev/null 2>&1 || true\n",
                host_ip
            ));
        } else {
            script.push_str(&format!(
                "/sbin/route -n delete -net {} >/dev/null 2>&1 || true\n",
                cidr
            ));
        }
    }

    run_admin_script(&script)?;
    save_state(paths, None);
    Ok(format!("已清理 {} 条分流路由，系统路由表已还原", routes.len()))
}

pub fn update_chnroute_list(paths: &AppPaths) -> Result<(String, usize), String> {
    let mut last_err = String::new();
    for (name, url) in CHNROUTE_SOURCES {
        let out = Command::new("/usr/bin/curl")
            .args(["-fsSL", "--connect-timeout", "10", "--max-time", "25", url])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let text = String::from_utf8_lossy(&o.stdout);
                let valid = parse_valid_cidrs(text.lines());
                if valid.len() < 1000 {
                    last_err = format!("{} 返回条数异常（仅 {} 条）", name, valid.len());
                    continue;
                }
                fs::write(&paths.chnroute_file, valid.join("\n") + "\n")
                    .map_err(|e| format!("保存规则文件失败：{}", e))?;
                return Ok((
                    format!("已从 {} 更新成功，共 {} 条国内 IP 网段", name, valid.len()),
                    valid.len(),
                ));
            }
            Ok(o) => {
                last_err = format!(
                    "{}: {}",
                    name,
                    String::from_utf8_lossy(&o.stderr).trim()
                );
            }
            Err(e) => {
                last_err = format!("{}: {}", name, e);
            }
        }
    }
    Err(format!(
        "所有规则源均下载失败（{}）。如果你当前未连外网，可稍后重试。",
        last_err
    ))
}

fn icmp_ping_ms(ip: &str) -> Option<f64> {
    let out = Command::new("/sbin/ping")
        .args(["-c", "1", "-t", "1", ip])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    if let Some(idx) = text.find("time=") {
        let rest = &text[idx + 5..];
        let num_str: String = rest
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        if let Ok(ms) = num_str.parse::<f64>() {
            return Some(ms);
        }
    }
    None
}

fn tcp_ping_ms(ip: &str, port: u16, timeout_ms: u64) -> Option<f64> {
    let v4: Ipv4Addr = ip.parse().ok()?;
    let addr = SocketAddr::new(IpAddr::V4(v4), port);
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms)) {
        Ok(_) => Some(start.elapsed().as_secs_f64() * 1000.0),
        Err(_) => None,
    }
}

fn measure_latency(ip: &str, prefer_tcp: bool) -> Option<(f64, &'static str)> {
    if prefer_tcp {
        if let Some(ms) = tcp_ping_ms(ip, 443, 1500) {
            return Some((ms, "tcp"));
        }
        if let Some(ms) = tcp_ping_ms(ip, 80, 1200) {
            return Some((ms, "tcp"));
        }
        if let Some(ms) = icmp_ping_ms(ip) {
            return Some((ms, "icmp"));
        }
    } else {
        if let Some(ms) = icmp_ping_ms(ip) {
            return Some((ms, "icmp"));
        }
        if let Some(ms) = tcp_ping_ms(ip, 443, 1500) {
            return Some((ms, "tcp"));
        }
        if let Some(ms) = tcp_ping_ms(ip, 80, 1200) {
            return Some((ms, "tcp"));
        }
    }
    None
}

pub fn test_route_json(raw_target: &str) -> String {
    let mut target = raw_target.trim().to_string();
    if target.is_empty() {
        return "{\"ok\":false,\"error\":\"请输入域名或 IP\"}".to_string();
    }
    if let Some(rest) = target.strip_prefix("https://") {
        target = rest.to_string();
    } else if let Some(rest) = target.strip_prefix("http://") {
        target = rest.to_string();
    }
    if let Some((host, _)) = target.split_once('/') {
        target = host.to_string();
    }
    if let Some((host, _)) = target.split_once(':') {
        target = host.to_string();
    }

    let resolved_ip = if let Ok(ip) = target.parse::<Ipv4Addr>() {
        ip.to_string()
    } else {
        match (target.as_str(), 80).to_socket_addrs() {
            Ok(addrs) => {
                let ipv4 = addrs
                    .filter_map(|a| match a {
                        SocketAddr::V4(v4) => Some(v4.ip().to_string()),
                        SocketAddr::V6(_) => None,
                    })
                    .next();
                match ipv4 {
                    Some(ip) => ip,
                    None => {
                        return "{\"ok\":false,\"error\":\"无法解析到 IPv4 地址\"}".to_string();
                    }
                }
            }
            Err(e) => {
                return format!(
                    "{{\"ok\":false,\"error\":{}}}",
                    json_escape(&format!("域名解析失败：{}", e))
                );
            }
        }
    };

    let out = match Command::new("/sbin/route")
        .args(["-n", "get", &resolved_ip])
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        Ok(o) => {
            return format!(
                "{{\"ok\":false,\"error\":{}}}",
                json_escape(&format!(
                    "路由查询失败：{}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ))
            );
        }
        Err(e) => {
            return format!(
                "{{\"ok\":false,\"error\":{}}}",
                json_escape(&format!("路由查询失败：{}", e))
            );
        }
    };

    let mut iface = String::new();
    let mut gw = String::new();
    let mut dest = String::new();
    let mut mask = String::new();
    for line in out.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("interface:") {
            iface = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("gateway:") {
            gw = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("destination:") {
            dest = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("mask:") {
            mask = v.trim().to_string();
        }
    }

    let is_vpn = iface.starts_with("utun")
        || iface.starts_with("ppp")
        || iface.starts_with("ipsec")
        || iface.starts_with("tun");
    let is_private = resolved_ip
        .parse::<Ipv4Addr>()
        .map(|ip| ip.is_private())
        .unwrap_or(false);
    let matched = if mask.is_empty() {
        dest
    } else {
        format!("{} / {}", dest, mask)
    };
    let gw_display = if gw.is_empty() {
        "(直连接口)".to_string()
    } else {
        gw
    };

    let latency = measure_latency(&resolved_ip, is_vpn);
    let ping_label = match latency {
        Some((ms, "tcp")) => format!("{:.1} ms · TCP", ms),
        Some((ms, _)) => format!("{:.1} ms", ms),
        None => "超时 / 不可达".to_string(),
    };
    let ping_ms_json = match latency {
        Some((ms, _)) => format!("{:.1}", ms),
        None => "null".to_string(),
    };

    let (mode, mode_label) = if is_vpn && is_private {
        ("corp", "公司内网 VPN")
    } else if is_vpn {
        ("vpn", "走 VPN 隧道")
    } else {
        ("direct", "本地宽带直连")
    };

    format!(
        "{{\"ok\":true,\"target\":{},\"ip\":{},\"interface\":{},\"gateway\":{},\"matched_route\":{},\"mode\":{},\"mode_label\":{},\"ping_ms\":{},\"ping_label\":{}}}",
        json_escape(&target),
        json_escape(&resolved_ip),
        json_escape(&iface),
        json_escape(&gw_display),
        json_escape(&matched),
        json_escape(mode),
        json_escape(mode_label),
        ping_ms_json,
        json_escape(&ping_label)
    )
}
