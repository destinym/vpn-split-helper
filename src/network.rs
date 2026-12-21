use crate::dns;
use crate::fsutil::{self, read_to_string_nofollow};
use crate::platform::{self, PhysInterface};
use crate::route_ctl;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use crate::platform::{daemon_status, install_daemon, uninstall_daemon};

const BUNDLED_CHNROUTE: &str = include_str!("../data/chnroute.txt");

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
    pub corp_file: PathBuf,
    pub targets_file: PathBuf,
    pub profiles_file: PathBuf,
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
        Self::from_data_dir(platform::default_data_dir())
    }

    pub fn from_data_dir(data_dir: PathBuf) -> Self {
        Self::from_data_dir_with_mode(data_dir, false)
    }

    pub fn from_data_dir_for_daemon(data_dir: PathBuf) -> Self {
        Self::from_data_dir_with_mode(data_dir, true)
    }

    fn from_data_dir_with_mode(data_dir: PathBuf, is_daemon: bool) -> Self {
        let _ = fs::create_dir_all(&data_dir);
        let chnroute_file = data_dir.join("chnroute.txt");

        let needs_seed = match fs::symlink_metadata(&chnroute_file) {
            Ok(meta) => !meta.is_file() || meta.len() == 0,
            Err(_) => true,
        };
        if needs_seed {
            let mut seeded = false;
            if !is_daemon {
                let candidates = [
                    env::current_exe()
                        .ok()
                        .and_then(|p| p.parent().map(|d| d.join("data/chnroute.txt"))),
                    Some(PathBuf::from("data/chnroute.txt")),
                    Some(PathBuf::from("../chnroute-gui/data/chnroute.txt")),
                ];
                for cand in candidates.into_iter().flatten() {
                    if let Ok(content) = read_to_string_nofollow(&cand) {
                        let valid = parse_public_chnroute_cidrs(content.lines());
                        if valid.len() >= 1000
                            && fsutil::write_atomic(
                                &chnroute_file,
                                (valid.join("\n") + "\n").as_bytes(),
                                0o644,
                            )
                            .is_ok()
                        {
                            seeded = true;
                            break;
                        }
                    }
                }
            }
            if !seeded {
                let _ = fsutil::write_atomic(&chnroute_file, BUNDLED_CHNROUTE.as_bytes(), 0o644);
            }
        }

        Self {
            chnroute_file,
            state_file: data_dir.join("state.txt"),
            custom_file: data_dir.join("custom_routes.txt"),
            corp_file: data_dir.join("corp_routes.txt"),
            targets_file: data_dir.join("test_targets.txt"),
            profiles_file: data_dir.join("profiles.json"),
            data_dir,
        }
    }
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

pub fn is_valid_iface_name(iface: &str) -> bool {
    platform::is_valid_iface_name(iface)
}

fn is_public_chnroute_cidr(cidr: &str) -> bool {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    // 拒绝 0.0.0.0/0、0.0.0.0/1 等过宽网段，防止上游规则被投毒导致全局流量绕过 VPN
    if !(8..=32).contains(&prefix) {
        return false;
    }
    let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
        return false;
    };
    let o = ip.octets();
    let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
    let is_reserved = o[0] == 0 || o[0] >= 240;
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || is_fake_ip(ip)
        || is_cgnat
        || is_reserved)
}

fn parse_public_chnroute_cidrs<I, S>(lines: I) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_valid_cidrs(lines)
        .into_iter()
        .filter(|cidr| is_public_chnroute_cidr(cidr))
        .collect()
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

fn normalize_wildcard_domain(raw: &str) -> Option<String> {
    let s = raw.trim().to_lowercase();
    let rest = s.strip_prefix("*.")?;
    let domain = normalize_domain(rest)?;
    Some(format!("*.{}", domain))
}

fn normalize_custom_entry(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    if let Some(cidr) = normalize_cidr(s) {
        return Some(cidr);
    }
    if let Some(wildcard) = normalize_wildcard_domain(s) {
        return Some(wildcard);
    }
    normalize_domain(s)
}

fn extract_wildcard_domains(entries: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for entry in entries {
        if let Some(rest) = entry.strip_prefix("*.") {
            if let Some(domain) = normalize_domain(rest) {
                if seen.insert(domain.clone()) {
                    out.push(domain);
                }
            }
        }
    }
    out
}

fn resolve_domain_via_dns(domain: &str, dns_servers: &[String]) -> Vec<String> {
    for ns in dns_servers {
        let Ok(ns_ip) = ns.trim().parse::<Ipv4Addr>() else {
            continue;
        };
        let ips: Vec<String> = dns::query_a(domain, ns_ip, Duration::from_secs(1))
            .into_iter()
            .map(|ip| ip.to_string())
            .collect();
        if !ips.is_empty() {
            return ips;
        }
    }
    Vec::new()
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
    match read_to_string_nofollow(path) {
        Ok(content) => parse_custom_entries(content.lines()),
        Err(_) => Vec::new(),
    }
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

fn has_domain_entries(entries: &[String]) -> bool {
    entries
        .iter()
        .any(|e| e.starts_with("*.") || normalize_cidr(e).is_none())
}

fn append_resolve_add_batch(
    batch: &mut String,
    domains: &[String],
    gw: &str,
    dns_servers: &[String],
) {
    for domain in domains {
        batch.push_str("resolve-add ");
        batch.push_str(domain);
        batch.push(' ');
        batch.push_str(gw);
        for ns in dns_servers {
            batch.push(' ');
            batch.push_str(ns);
        }
        batch.push('\n');
    }
}

fn parse_resolved_batch_output(output: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    for line in output.lines() {
        let Some(rest) = line.trim().strip_prefix("resolved:") else {
            continue;
        };
        let Some((domain, ips_str)) = rest.split_once('=') else {
            continue;
        };
        let ips: Vec<String> = ips_str
            .split(',')
            .filter_map(|s| s.trim().parse::<Ipv4Addr>().ok().map(|ip| ip.to_string()))
            .collect();
        if !domain.is_empty() && !ips.is_empty() {
            out.push((domain.to_string(), ips));
        }
    }
    out
}

const SYSTEM_RESOLVE_TIMEOUT: Duration = Duration::from_secs(2);

fn resolve_system_ipv4_with_timeout(domain: &str, timeout: Duration) -> Vec<String> {
    let domain_owned = domain.to_string();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut ips = Vec::new();
        let mut seen_ip = HashSet::new();
        if let Ok(addrs) = (domain_owned.as_str(), 443).to_socket_addrs() {
            for addr in addrs {
                if let SocketAddr::V4(v4) = addr {
                    let ip = *v4.ip();
                    if !is_routable_resolved_ip(ip) {
                        continue;
                    }
                    let ip_s = ip.to_string();
                    if seen_ip.insert(ip_s.clone()) {
                        ips.push(ip_s);
                        if ips.len() >= MAX_RESOLVED_IPS_PER_DOMAIN {
                            break;
                        }
                    }
                }
            }
        }
        let _ = tx.send(ips);
    });
    rx.recv_timeout(timeout).unwrap_or_default()
}

fn resolve_single_domain_entry(entry: &str, fallback_dns: &[String]) -> Vec<String> {
    let mut ips = resolve_system_ipv4_with_timeout(entry, SYSTEM_RESOLVE_TIMEOUT);
    if ips.is_empty() && !fallback_dns.is_empty() {
        let mut seen_ip = HashSet::new();
        for ip_s in resolve_domain_via_dns(entry, fallback_dns) {
            if !ip_s
                .parse::<Ipv4Addr>()
                .map(is_routable_resolved_ip)
                .unwrap_or(false)
            {
                continue;
            }
            if seen_ip.insert(ip_s.clone()) {
                ips.push(ip_s);
                if ips.len() >= MAX_RESOLVED_IPS_PER_DOMAIN {
                    break;
                }
            }
        }
    }
    ips
}

fn resolve_custom_entries_to_cidrs(
    entries: &[String],
    fallback_dns: &[String],
) -> (Vec<String>, Vec<String>, Vec<String>) {
    enum EntryKind<'a> {
        Skip,
        Cidr(String),
        Domain(&'a str),
    }

    let mut parsed = Vec::with_capacity(entries.len());
    let mut domain_positions = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.starts_with("*.") {
            // 通配符域名走 macOS /etc/resolver Split DNS，不在这里做单 IP 解析
            parsed.push(EntryKind::Skip);
        } else if let Some(cidr) = normalize_cidr(entry) {
            parsed.push(EntryKind::Cidr(cidr));
        } else {
            domain_positions.push((idx, entry.as_str()));
            parsed.push(EntryKind::Domain(entry.as_str()));
        }
    }

    // 并发解析域名并限制单域名系统解析超时，避免切网后旧路由导致 osascript 弹窗长时间阻塞
    let resolved_domains: Vec<Vec<String>> = if domain_positions.len() <= 1 {
        domain_positions
            .iter()
            .map(|(_, entry)| resolve_single_domain_entry(entry, fallback_dns))
            .collect()
    } else {
        thread::scope(|s| {
            let handles: Vec<_> = domain_positions
                .iter()
                .map(|(_, entry)| {
                    s.spawn(move || resolve_single_domain_entry(entry, fallback_dns))
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        })
    };

    let mut cidrs = Vec::new();
    let mut resolved_notes = Vec::new();
    let mut failed_domains = Vec::new();
    let mut domain_iter = resolved_domains.into_iter();

    for kind in parsed {
        match kind {
            EntryKind::Skip => {}
            EntryKind::Cidr(cidr) => cidrs.push(cidr),
            EntryKind::Domain(entry) => {
                let ips = domain_iter.next().unwrap_or_default();
                if !ips.is_empty() {
                    for ip_s in &ips {
                        cidrs.push(format!("{}/32", ip_s));
                    }
                    resolved_notes.push(format!("{} → {}", entry, ips.join(", ")));
                } else {
                    failed_domains.push(entry.to_string());
                }
            }
        }
    }
    (cidrs, resolved_notes, failed_domains)
}

fn load_lines_file(path: &Path) -> Vec<String> {
    match read_to_string_nofollow(path) {
        Ok(content) => parse_public_chnroute_cidrs(content.lines()),
        Err(_) => Vec::new(),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub custom_routes: Vec<String>,
    #[serde(default)]
    pub corp_routes: Vec<String>,
    #[serde(default)]
    pub corp_interface: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProfileStore {
    pub active_id: String,
    pub profiles: Vec<RouteProfile>,
}

fn sanitize_profile_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("配置名称不能为空".to_string());
    }
    if trimmed.chars().count() > 32 {
        return Err("配置名称不能超过 32 个字符".to_string());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("配置名称包含非法控制字符".to_string());
    }
    Ok(trimmed.to_string())
}

fn sanitize_corp_iface_optional(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if !is_valid_iface_name(trimmed) {
        return Err(format!("公司内网 VPN 网卡名格式不正确：{}", trimmed));
    }
    Ok(trimmed.to_string())
}

fn sync_active_profile_files(paths: &AppPaths, store: &ProfileStore) {
    if let Some(active) = store.profiles.iter().find(|p| p.id == store.active_id) {
        let _ = fsutil::write_atomic(
            &paths.custom_file,
            active.custom_routes.join("\n").as_bytes(),
            0o644,
        );
        let _ = fsutil::write_atomic(
            &paths.corp_file,
            active.corp_routes.join("\n").as_bytes(),
            0o644,
        );
    }
}

fn save_profile_store(paths: &AppPaths, store: &ProfileStore) -> Result<(), String> {
    let json = serde_json::to_string_pretty(store)
        .map_err(|e| format!("序列化配置失败：{}", e))?;
    fsutil::write_atomic(&paths.profiles_file, json.as_bytes(), 0o644)
        .map_err(|e| format!("保存配置文件失败：{}", e))?;
    sync_active_profile_files(paths, store);
    Ok(())
}

pub fn load_profile_store(paths: &AppPaths) -> ProfileStore {
    if let Ok(content) = read_to_string_nofollow(&paths.profiles_file) {
        if let Ok(mut store) = serde_json::from_str::<ProfileStore>(&content) {
            if !store.profiles.is_empty() {
                for p in &mut store.profiles {
                    p.custom_routes = parse_custom_entries(&p.custom_routes);
                    p.corp_routes = parse_custom_entries(&p.corp_routes);
                    let trimmed_iface = p.corp_interface.trim();
                    p.corp_interface = if is_valid_iface_name(trimmed_iface) {
                        trimmed_iface.to_string()
                    } else {
                        String::new()
                    };
                }
                if !store.profiles.iter().any(|p| p.id == store.active_id) {
                    store.active_id = store.profiles[0].id.clone();
                }
                return store;
            }
        }
    }

    // 首次升级或初次运行：创建「公司」与「家」两个默认场景，并将原有规则无缝迁移到「公司」
    let legacy_custom = load_custom_entries(&paths.custom_file);
    let legacy_corp = load_custom_entries(&paths.corp_file);
    let store = ProfileStore {
        active_id: "office".to_string(),
        profiles: vec![
            RouteProfile {
                id: "office".to_string(),
                name: "公司".to_string(),
                custom_routes: legacy_custom,
                corp_routes: legacy_corp,
                corp_interface: String::new(),
            },
            RouteProfile {
                id: "home".to_string(),
                name: "家".to_string(),
                custom_routes: Vec::new(),
                corp_routes: Vec::new(),
                corp_interface: String::new(),
            },
        ],
    };
    let _ = save_profile_store(paths, &store);
    store
}

fn active_profile_from_store(store: &ProfileStore) -> &RouteProfile {
    store
        .profiles
        .iter()
        .find(|p| p.id == store.active_id)
        .unwrap_or(&store.profiles[0])
}

fn generate_profile_id(existing: &[RouteProfile]) -> String {
    let base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    for suffix in 0..100u32 {
        let cand = if suffix == 0 {
            format!("p_{}", base)
        } else {
            format!("p_{}_{}", base, suffix)
        };
        if !existing.iter().any(|p| p.id == cand) {
            return cand;
        }
    }
    format!("p_{}_{}", base, std::process::id())
}

pub fn create_profile(
    paths: &AppPaths,
    raw_name: &str,
    copy_from_id: Option<&str>,
    custom_routes: Option<Vec<String>>,
    corp_routes: Option<Vec<String>>,
    corp_interface: Option<String>,
) -> Result<(String, String), String> {
    let name = sanitize_profile_name(raw_name)?;
    let mut store = load_profile_store(paths);
    if store.profiles.len() >= 20 {
        return Err("最多支持创建 20 个配置场景".to_string());
    }
    let copied = copy_from_id.and_then(|cid| store.profiles.iter().find(|p| p.id == cid).cloned());

    let final_custom = match custom_routes {
        Some(list) => parse_custom_entries(&list),
        None => copied
            .as_ref()
            .map(|p| p.custom_routes.clone())
            .unwrap_or_default(),
    };
    let final_corp = match corp_routes {
        Some(list) => parse_custom_entries(&list),
        None => copied
            .as_ref()
            .map(|p| p.corp_routes.clone())
            .unwrap_or_default(),
    };
    let final_iface = match corp_interface {
        Some(raw) => sanitize_corp_iface_optional(&raw)?,
        None => copied
            .as_ref()
            .map(|p| p.corp_interface.clone())
            .unwrap_or_default(),
    };

    let id = generate_profile_id(&store.profiles);
    store.profiles.push(RouteProfile {
        id: id.clone(),
        name: name.clone(),
        custom_routes: final_custom,
        corp_routes: final_corp,
        corp_interface: final_iface,
    });
    save_profile_store(paths, &store)?;
    Ok((id, format!("已创建配置「{}」", name)))
}

pub fn update_profile(
    paths: &AppPaths,
    profile_id: &str,
    raw_name: Option<&str>,
    custom_routes: Option<Vec<String>>,
    corp_routes: Option<Vec<String>>,
    corp_interface: Option<String>,
) -> Result<String, String> {
    let mut store = load_profile_store(paths);
    let Some(profile) = store.profiles.iter_mut().find(|p| p.id == profile_id) else {
        return Err("未找到指定的配置".to_string());
    };
    if let Some(name_in) = raw_name {
        profile.name = sanitize_profile_name(name_in)?;
    }
    if let Some(list) = custom_routes {
        profile.custom_routes = parse_custom_entries(&list);
    }
    if let Some(list) = corp_routes {
        profile.corp_routes = parse_custom_entries(&list);
    }
    if let Some(iface_in) = corp_interface {
        profile.corp_interface = sanitize_corp_iface_optional(&iface_in)?;
    }
    let updated_name = profile.name.clone();
    save_profile_store(paths, &store)?;
    Ok(format!("已保存配置「{}」", updated_name))
}

pub fn delete_profile(paths: &AppPaths, profile_id: &str) -> Result<String, String> {
    let mut store = load_profile_store(paths);
    if store.profiles.len() <= 1 {
        return Err("至少需要保留一个配置".to_string());
    }
    let Some(pos) = store.profiles.iter().position(|p| p.id == profile_id) else {
        return Err("未找到指定的配置".to_string());
    };
    if store.active_id == profile_id && load_state(paths).is_some() {
        return Err("当前配置正在生效中，请先切换到其他配置再删除".to_string());
    }
    let removed = store.profiles.remove(pos);
    if store.active_id == profile_id {
        store.active_id = store.profiles[0].id.clone();
    }
    save_profile_store(paths, &store)?;
    Ok(format!("已删除配置「{}」", removed.name))
}

pub fn switch_profile(
    paths: &AppPaths,
    profile_id: &str,
    gateway_opt: Option<&str>,
) -> Result<String, String> {
    let mut store = load_profile_store(paths);
    let Some(target) = store.profiles.iter().find(|p| p.id == profile_id).cloned() else {
        return Err("未找到指定的配置".to_string());
    };

    let prev_store = store.clone();
    let is_split_active = if let Some(st) = load_state(paths) {
        let sample = if st.sample_cidr.is_empty() {
            "1.0.1.0/24".to_string()
        } else {
            st.sample_cidr.clone()
        };
        let (_, daemon_running) = daemon_status();
        check_route_active(&sample, &st.gateway) || daemon_running
    } else {
        false
    };

    store.active_id = target.id.clone();
    save_profile_store(paths, &store)?;

    if !is_split_active {
        return Ok(format!("已切换到配置「{}」", target.name));
    }

    let gw = gateway_opt
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| get_physical_interfaces().first().map(|i| i.gateway.clone()))
        .or_else(|| load_state(paths).map(|s| s.gateway))
        .unwrap_or_default();

    if gw.is_empty() {
        let _ = save_profile_store(paths, &prev_store);
        return Err("未检测到当前物理网卡网关，无法应用新配置".to_string());
    }

    match enable_split(
        paths,
        &gw,
        Some(target.custom_routes.clone()),
        Some(target.corp_routes.clone()),
        Some(target.corp_interface.clone()),
    ) {
        Ok(detail) => Ok(format!("已切换到「{}」· {}", target.name, detail)),
        Err(err) => {
            // 应用失败（例如取消密码授权或未连公司内网 VPN）时回滚当前选中配置，保证界面与内核路由一致
            let _ = save_profile_store(paths, &prev_store);
            Err(format!("切换到「{}」失败：{}", target.name, err))
        }
    }
}

pub fn save_custom_routes(paths: &AppPaths, routes: &[String]) -> Vec<String> {
    let valid = parse_custom_entries(routes);
    let mut store = load_profile_store(paths);
    if let Some(active) = store.profiles.iter_mut().find(|p| p.id == store.active_id) {
        active.custom_routes = valid.clone();
    }
    let _ = save_profile_store(paths, &store);
    valid
}

pub fn save_corp_routes(paths: &AppPaths, routes: &[String]) -> Vec<String> {
    let valid = parse_custom_entries(routes);
    let mut store = load_profile_store(paths);
    if let Some(active) = store.profiles.iter_mut().find(|p| p.id == store.active_id) {
        active.corp_routes = valid.clone();
    }
    let _ = save_profile_store(paths, &store);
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
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        return Some(ip.to_string());
    }
    if s.starts_with('.') || s.ends_with('.') || s.contains("..") {
        return None;
    }
    let valid_host = s.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    });
    if !valid_host {
        return None;
    }
    Some(s)
}

pub fn load_test_targets(paths: &AppPaths) -> Vec<String> {
    if let Ok(content) = read_to_string_nofollow(&paths.targets_file) {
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
    let _ = fsutil::write_atomic(&paths.targets_file, valid.join("\n").as_bytes(), 0o644);
    valid
}

fn load_state_header(paths: &AppPaths) -> Option<(String, String, String)> {
    let file = fsutil::open_read_nofollow(&paths.state_file).ok()?;
    let mut reader = BufReader::new(file);
    let mut gateway = String::new();
    let mut enabled_at = String::new();
    let mut sample_cidr = String::new();
    if reader.read_line(&mut gateway).ok()? == 0 {
        return None;
    }
    if reader.read_line(&mut enabled_at).ok()? == 0 {
        return None;
    }
    let _ = reader.read_line(&mut sample_cidr);
    let gateway_ip: Ipv4Addr = gateway.trim().parse().ok()?;
    Some((
        gateway_ip.to_string(),
        enabled_at.trim().to_string(),
        sample_cidr.trim().to_string(),
    ))
}

fn load_state(paths: &AppPaths) -> Option<SavedState> {
    let content = read_to_string_nofollow(&paths.state_file).ok()?;
    let mut lines = content.lines();
    let gateway_ip: Ipv4Addr = lines.next()?.trim().parse().ok()?;
    let enabled_at = lines.next()?.trim().to_string();
    let sample_cidr = lines.next()?.trim().to_string();
    let routes: Vec<String> = parse_valid_cidrs(lines);
    if routes.is_empty() {
        return None;
    }
    Some(SavedState {
        gateway: gateway_ip.to_string(),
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
            let _ = fsutil::write_atomic(&paths.state_file, buf.as_bytes(), 0o644);
        }
    }
}

fn format_timestamp_now() -> String {
    platform::format_timestamp_now()
}

fn format_file_mtime(path: &Path) -> String {
    platform::format_file_mtime(path)
}

fn get_physical_interfaces() -> Vec<PhysInterface> {
    platform::get_physical_interfaces()
}

fn is_tunnel_iface(iface: &str) -> bool {
    platform::is_tunnel_iface(iface)
}

fn is_ip_routed_via_tunnel(ip: &str) -> bool {
    platform::lookup_route(ip)
        .map(|r| is_tunnel_iface(&r.iface))
        .unwrap_or(false)
}

fn get_physical_dns_servers(phys_ifaces: &[PhysInterface], gw: &str) -> Vec<String> {
    platform::get_physical_dns_servers(phys_ifaces, gw)
}

fn append_split_dns_batch(batch: &mut String, domains: &[String], dns_servers: &[String]) {
    if domains.is_empty() || dns_servers.is_empty() {
        batch.push_str("dns-prune\n");
        return;
    }
    batch.push_str("dns-prune");
    for d in domains {
        batch.push(' ');
        batch.push_str(d);
    }
    batch.push('\n');
    let ns_joined = dns_servers.join(" ");
    for d in domains {
        batch.push_str("dns-add ");
        batch.push_str(d);
        batch.push(' ');
        batch.push_str(&ns_joined);
        batch.push('\n');
    }
}

fn detect_vpn_status() -> platform::VpnStatus {
    platform::detect_vpn_status()
}

fn check_route_active(sample_cidr: &str, expected_gw: &str) -> bool {
    let Some((ip_str, _)) = sample_cidr.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
        return false;
    };
    let test_ip = Ipv4Addr::from(u32::from(ip).saturating_add(1)).to_string();
    platform::lookup_route(&test_ip)
        .map(|r| r.gateway == expected_gw)
        .unwrap_or(false)
}

fn run_admin_route_batch(batch_body: &str) -> Result<String, String> {
    platform::run_admin_route_batch(batch_body)
}

pub fn build_status_json(paths: &AppPaths) -> String {
    let interfaces = get_physical_interfaces();
    let detected_gw = interfaces
        .first()
        .map(|i| i.gateway.clone())
        .unwrap_or_default();
    let vpn = detect_vpn_status();

    let chnroutes = load_lines_file(&paths.chnroute_file);
    let profile_store = load_profile_store(paths);
    let active_profile = active_profile_from_store(&profile_store);
    let custom_routes = active_profile.custom_routes.clone();
    let corp_routes = active_profile.corp_routes.clone();
    let active_corp_interface = active_profile.corp_interface.clone();
    let active_profile_id = active_profile.id.clone();
    let active_profile_name = active_profile.name.clone();
    let profiles_json =
        serde_json::to_string(&profile_store.profiles).unwrap_or_else(|_| "[]".to_string());
    let test_targets = load_test_targets(paths);
    let updated_at = format_file_mtime(&paths.chnroute_file);

    let mut enabled = false;
    let mut gateway_mismatch = false;
    let mut active_gateway = String::new();
    let mut active_count = 0usize;
    let mut enabled_at = String::new();

    let (daemon_installed, daemon_running) = daemon_status();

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
        } else if daemon_running && !detected_gw.is_empty() {
            // 后台守护运行中且切网/唤醒导致旧路由被系统清空时，保留 state.txt 等守护自动切到新网关
            enabled = true;
            gateway_mismatch = detected_gw != st.gateway;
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
        "{{\"enabled\":{},\"gateway_mismatch\":{},\"active_gateway\":{},\"active_count\":{},\"enabled_at\":{},\"interfaces\":[{}],\"detected_gateway\":{},\"vpn\":{{\"active\":{},\"interfaces\":{},\"corp_interfaces\":{},\"default_interface\":{},\"default_gateway\":{}}},\"chnroute_count\":{},\"chnroute_updated_at\":{},\"custom_routes\":{},\"corp_routes\":{},\"corp_interface\":{},\"active_profile_id\":{},\"active_profile_name\":{},\"profiles\":{},\"test_targets\":{},\"daemon_installed\":{},\"daemon_running\":{},\"data_dir\":{}}}",
        enabled,
        gateway_mismatch,
        json_escape(&active_gateway),
        active_count,
        json_escape(&enabled_at),
        ifaces_json.join(","),
        json_escape(&detected_gw),
        vpn.active,
        json_string_array(&vpn.interfaces),
        json_string_array(&vpn.corp_interfaces),
        json_escape(&vpn.default_interface),
        json_escape(&vpn.default_gateway),
        chnroutes.len(),
        json_escape(&updated_at),
        json_string_array(&custom_routes),
        json_string_array(&corp_routes),
        json_escape(&active_corp_interface),
        json_escape(&active_profile_id),
        json_escape(&active_profile_name),
        profiles_json,
        json_string_array(&test_targets),
        daemon_installed,
        daemon_running,
        json_escape(&paths.data_dir.display().to_string())
    )
}

pub fn enable_split(
    paths: &AppPaths,
    gateway: &str,
    custom_routes_opt: Option<Vec<String>>,
    corp_routes_opt: Option<Vec<String>>,
    corp_iface_opt: Option<String>,
) -> Result<String, String> {
    let gw_ip: Ipv4Addr = gateway
        .trim()
        .parse()
        .map_err(|_| format!("网关地址格式不正确：{}", gateway))?;
    let gw = gw_ip.to_string();

    // 校验目标网关是否属于当前物理局域网，防止切网后误将旧网关写入 VPN 隧道
    let phys_ifaces = get_physical_interfaces();
    let is_detected_gw = phys_ifaces.iter().any(|i| i.gateway == gw);
    if !is_detected_gw {
        if let Ok(lookup) = platform::lookup_route(&gw) {
            let gw_iface = lookup.iface;
            if gw_iface.is_empty() || is_tunnel_iface(&gw_iface) {
                let hint = phys_ifaces
                    .first()
                    .map(|i| format!("（当前检测到的物理网关为 {}）", i.gateway))
                    .unwrap_or_default();
                return Err(format!(
                    "网关 {} 不在当前本地物理网络中{}，请更新为当前物理网关后重试",
                    gw, hint
                ));
            }
        }
    }

    let chnroutes = load_lines_file(&paths.chnroute_file);
    if chnroutes.is_empty() {
        return Err("本地没有国内 IP 清单，请先点击「在线更新规则库」".to_string());
    }

    let custom = match custom_routes_opt {
        Some(list) => save_custom_routes(paths, &list),
        None => load_custom_entries(&paths.custom_file),
    };
    let split_dns_domains = extract_wildcard_domains(&custom);
    let dns_servers = get_physical_dns_servers(&phys_ifaces, &gw);
    let (mut custom_cidrs, mut resolved_notes, custom_failed) =
        resolve_custom_entries_to_cidrs(&custom, &dns_servers);
    if has_domain_entries(&custom) {
        for ns in &dns_servers {
            let ns_cidr = format!("{}/32", ns);
            if ns != &gw && (is_ip_routed_via_tunnel(ns) || check_route_active(&ns_cidr, &gw)) {
                custom_cidrs.push(ns_cidr);
            }
        }
    }

    let corp_entries = match corp_routes_opt {
        Some(list) => save_corp_routes(paths, &list),
        None => load_custom_entries(&paths.corp_file),
    };
    let (corp_cidrs_raw, corp_notes, corp_failed) =
        resolve_custom_entries_to_cidrs(&corp_entries, &[]);
    let corp_cidrs = parse_valid_cidrs(corp_cidrs_raw);

    let corp_iface_override = match corp_iface_opt {
        Some(raw) => {
            let sanitized = sanitize_corp_iface_optional(&raw)?;
            let mut store = load_profile_store(paths);
            if let Some(active) = store.profiles.iter_mut().find(|p| p.id == store.active_id) {
                active.corp_interface = sanitized.clone();
            }
            let _ = save_profile_store(paths, &store);
            sanitized
        }
        None => {
            let store = load_profile_store(paths);
            active_profile_from_store(&store).corp_interface.clone()
        }
    };

    let corp_iface = if !corp_iface_override.is_empty() {
        corp_iface_override
    } else {
        detect_vpn_status()
            .corp_interfaces
            .into_iter()
            .next()
            .unwrap_or_default()
    };

    if !corp_cidrs.is_empty() && corp_iface.is_empty() {
        return Err(
            "配置了「走公司内网 VPN」规则，但未检测到公司内网 VPN 网卡（如 utun9），请先连接公司零信任客户端或在下方手动填写网卡名"
                .to_string(),
        );
    }

    let corp_set: HashSet<String> = corp_cidrs.iter().cloned().collect();
    let mut direct_routes: Vec<String> =
        parse_valid_cidrs(chnroutes.into_iter().chain(custom_cidrs))
            .into_iter()
            .filter(|cidr| !corp_set.contains(cidr))
            .collect();
    if direct_routes.is_empty() && corp_cidrs.is_empty() && custom_failed.is_empty() {
        return Err("没有可写入的有效网段".to_string());
    }

    let mut batch = String::with_capacity((direct_routes.len() + corp_cidrs.len()) * 40);
    if let Some(old) = load_state(paths) {
        if old.gateway != gw {
            for cidr in &old.routes {
                batch.push_str("del ");
                batch.push_str(cidr);
                batch.push('\n');
            }
        } else {
            // 同一网关下重新应用规则时，自动清理已删除的旧路由，无需先关闭再开启
            let new_set: HashSet<&str> = direct_routes
                .iter()
                .chain(corp_cidrs.iter())
                .map(|s| s.as_str())
                .collect();
            for cidr in &old.routes {
                if !new_set.contains(cidr.as_str()) {
                    batch.push_str("del ");
                    batch.push_str(cidr);
                    batch.push('\n');
                }
            }
        }
    }

    for cidr in &direct_routes {
        batch.push_str("add ");
        batch.push_str(cidr);
        batch.push(' ');
        batch.push_str(&gw);
        batch.push('\n');
    }
    for cidr in &corp_cidrs {
        batch.push_str("add-if ");
        batch.push_str(cidr);
        batch.push(' ');
        batch.push_str(&corp_iface);
        batch.push('\n');
    }
    append_split_dns_batch(&mut batch, &split_dns_domains, &dns_servers);
    append_resolve_add_batch(&mut batch, &custom_failed, &gw, &dns_servers);

    let batch_output = run_admin_route_batch(&batch)?;
    let late_resolved = parse_resolved_batch_output(&batch_output);
    let mut late_resolved_domains = HashSet::new();
    let mut late_cidrs = Vec::new();
    for (domain, ips) in late_resolved {
        late_resolved_domains.insert(domain.clone());
        for ip in &ips {
            late_cidrs.push(format!("{}/32", ip));
        }
        resolved_notes.push(format!("{} → {}", domain, ips.join(", ")));
    }
    if !late_cidrs.is_empty() {
        direct_routes = parse_valid_cidrs(direct_routes.into_iter().chain(late_cidrs))
            .into_iter()
            .filter(|cidr| !corp_set.contains(cidr))
            .collect();
    }

    let mut failed_domains: Vec<String> = custom_failed
        .into_iter()
        .filter(|d| !late_resolved_domains.contains(d))
        .collect();
    failed_domains.extend(corp_failed);

    let all_saved_routes = parse_valid_cidrs(
        direct_routes
            .iter()
            .cloned()
            .chain(corp_cidrs.iter().cloned()),
    );
    let sample_cidr = direct_routes
        .first()
        .cloned()
        .unwrap_or_else(|| all_saved_routes[0].clone());

    let st = SavedState {
        gateway: gw.clone(),
        count: direct_routes.len(),
        sample_cidr,
        enabled_at: format_timestamp_now(),
        routes: all_saved_routes,
    };
    save_state(paths, Some(&st));

    let mut msg = format!("已成功写入 {} 条直连路由（网关：{}）", direct_routes.len(), gw);
    if !corp_cidrs.is_empty() {
        msg.push_str(&format!(
            "，以及 {} 条公司内网 VPN 路由（网卡：{}）",
            corp_cidrs.len(),
            corp_iface
        ));
    }
    if !resolved_notes.is_empty() {
        msg.push_str(&format!("；自定义直连：{}", resolved_notes.join("、")));
    }
    if !split_dns_domains.is_empty() && !dns_servers.is_empty() {
        let wildcards: Vec<String> = split_dns_domains
            .iter()
            .map(|d| format!("*.{}", d))
            .collect();
        msg.push_str(&format!(
            "；Split DNS：{} → {}",
            wildcards.join("、"),
            dns_servers.join(", ")
        ));
    }
    if !corp_notes.is_empty() {
        msg.push_str(&format!("；公司内网 VPN：{}", corp_notes.join("、")));
    }
    if !failed_domains.is_empty() {
        msg.push_str(&format!("；以下域名暂未解析到 IPv4：{}", failed_domains.join("、")));
    }
    Ok(msg)
}

fn has_managed_resolvers() -> bool {
    platform::has_managed_resolvers()
}

pub fn disable_split(paths: &AppPaths) -> Result<String, String> {
    let saved_state = load_state(paths);
    let routes = match &saved_state {
        Some(st) => st.routes.clone(),
        None => {
            let chn = load_lines_file(&paths.chnroute_file);
            let custom = load_custom_entries(&paths.custom_file);
            let (custom_cidrs, _, _) = resolve_custom_entries_to_cidrs(&custom, &[]);
            parse_valid_cidrs(chn.into_iter().chain(custom_cidrs))
        }
    };

    if routes.is_empty() {
        save_state(paths, None);
        if has_managed_resolvers() {
            let _ = run_admin_route_batch("dns-prune\n");
        }
        return Ok("当前没有需要清理的路由".to_string());
    }

    let mut batch = String::with_capacity(routes.len() * 24 + 32);
    for cidr in &routes {
        batch.push_str("del ");
        batch.push_str(cidr);
        batch.push('\n');
    }
    batch.push_str("dns-prune\n");

    // 先移除 state.txt，防止后台守护在清理过程中误判为掉路由而回写；若授权取消/失败再恢复
    save_state(paths, None);
    if let Err(err) = run_admin_route_batch(&batch) {
        if let Some(st) = &saved_state {
            save_state(paths, Some(st));
        }
        return Err(err);
    }
    Ok(format!("已清理 {} 条分流路由，系统路由表已还原", routes.len()))
}

pub fn update_chnroute_list(paths: &AppPaths) -> Result<(String, usize), String> {
    let mut last_err = String::new();
    for (name, url) in CHNROUTE_SOURCES {
        match platform::http_get_text(url) {
            Ok(text) => {
                let valid = parse_public_chnroute_cidrs(text.lines());
                if valid.len() < 1000 {
                    last_err = format!("{} 返回条数异常（仅 {} 条）", name, valid.len());
                    continue;
                }
                fsutil::write_atomic(
                    &paths.chnroute_file,
                    (valid.join("\n") + "\n").as_bytes(),
                    0o644,
                )
                .map_err(|e| format!("保存规则文件失败：{}", e))?;
                return Ok((
                    format!("已从 {} 更新成功，共 {} 条国内 IP 网段", name, valid.len()),
                    valid.len(),
                ));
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
    platform::icmp_ping_ms(ip)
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
        if let Some(ms) = tcp_ping_ms(ip, 443, 3000) {
            return Some((ms, "tcp"));
        }
        if let Some(ms) = tcp_ping_ms(ip, 80, 2000) {
            return Some((ms, "tcp"));
        }
        if let Some(ms) = icmp_ping_ms(ip) {
            return Some((ms, "icmp"));
        }
    } else {
        if let Some(ms) = icmp_ping_ms(ip) {
            return Some((ms, "icmp"));
        }
        if let Some(ms) = tcp_ping_ms(ip, 443, 3000) {
            return Some((ms, "tcp"));
        }
        if let Some(ms) = tcp_ping_ms(ip, 80, 2000) {
            return Some((ms, "tcp"));
        }
    }
    None
}

pub fn test_route_json(raw_target: &str) -> String {
    if raw_target.trim().is_empty() {
        return "{\"ok\":false,\"error\":\"请输入域名或 IP\"}".to_string();
    }
    let Some(target) = clean_target(raw_target) else {
        return "{\"ok\":false,\"error\":\"请输入有效的域名或 IPv4 地址\"}".to_string();
    };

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

    let lookup = match platform::lookup_route(&resolved_ip) {
        Ok(r) => r,
        Err(e) => {
            return format!("{{\"ok\":false,\"error\":{}}}", json_escape(&e));
        }
    };
    let iface = lookup.iface;
    let gw = lookup.gateway;
    let dest = lookup.dest;
    let mask = lookup.mask;

    let is_vpn = is_tunnel_iface(&iface);
    let is_private = resolved_ip
        .parse::<Ipv4Addr>()
        .map(|ip| ip.is_private())
        .unwrap_or(false);
    let vpn_status = detect_vpn_status();
    let is_corp_iface = is_vpn && vpn_status.corp_interfaces.contains(&iface);
    let is_outer_vpn_iface = is_vpn && vpn_status.interfaces.contains(&iface);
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

    let (mode, mode_label) = if is_corp_iface || (is_vpn && is_private && !is_outer_vpn_iface) {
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

fn apply_split_direct_as_root(paths: &AppPaths, old: &SavedState, gw: &str) -> Result<String, String> {
    let chnroutes = load_lines_file(&paths.chnroute_file);
    if chnroutes.is_empty() {
        return Err("本地规则库为空".to_string());
    }
    let phys_ifaces = get_physical_interfaces();
    let custom = load_custom_entries(&paths.custom_file);
    let split_dns_domains = extract_wildcard_domains(&custom);
    let dns_servers = get_physical_dns_servers(&phys_ifaces, gw);
    let (mut custom_cidrs, _, custom_failed) =
        resolve_custom_entries_to_cidrs(&custom, &dns_servers);
    if has_domain_entries(&custom) {
        for ns in &dns_servers {
            let ns_cidr = format!("{}/32", ns);
            if ns != gw && (is_ip_routed_via_tunnel(ns) || check_route_active(&ns_cidr, gw)) {
                custom_cidrs.push(ns_cidr);
            }
        }
    }

    let corp_entries = load_custom_entries(&paths.corp_file);
    let (corp_cidrs_raw, _, _) = resolve_custom_entries_to_cidrs(&corp_entries, &[]);
    let corp_cidrs = parse_valid_cidrs(corp_cidrs_raw);
    let profile_corp_iface = read_to_string_nofollow(&paths.profiles_file)
        .ok()
        .and_then(|s| serde_json::from_str::<ProfileStore>(&s).ok())
        .and_then(|store| {
            store
                .profiles
                .into_iter()
                .find(|p| p.id == store.active_id)
                .map(|p| p.corp_interface.trim().to_string())
        })
        .filter(|s| !s.is_empty() && is_valid_iface_name(s));
    let corp_iface = profile_corp_iface
        .or_else(|| {
            detect_vpn_status()
                .corp_interfaces
                .into_iter()
                .next()
        })
        .unwrap_or_default();

    let corp_set: HashSet<String> = corp_cidrs.iter().cloned().collect();
    let mut direct_routes: Vec<String> =
        parse_valid_cidrs(chnroutes.into_iter().chain(custom_cidrs))
            .into_iter()
            .filter(|cidr| !corp_set.contains(cidr))
            .collect();

    let mut batch = String::with_capacity((old.routes.len() + direct_routes.len() + corp_cidrs.len()) * 32);
    if old.gateway != gw {
        for cidr in &old.routes {
            batch.push_str("del ");
            batch.push_str(cidr);
            batch.push('\n');
        }
    } else {
        let new_set: HashSet<&str> = direct_routes
            .iter()
            .chain(corp_cidrs.iter())
            .map(|s| s.as_str())
            .collect();
        for cidr in &old.routes {
            if !new_set.contains(cidr.as_str()) {
                batch.push_str("del ");
                batch.push_str(cidr);
                batch.push('\n');
            }
        }
    }
    for cidr in &direct_routes {
        batch.push_str("add ");
        batch.push_str(cidr);
        batch.push(' ');
        batch.push_str(gw);
        batch.push('\n');
    }
    if !corp_iface.is_empty() {
        for cidr in &corp_cidrs {
            batch.push_str("add-if ");
            batch.push_str(cidr);
            batch.push(' ');
            batch.push_str(&corp_iface);
            batch.push('\n');
        }
    }
    append_split_dns_batch(&mut batch, &split_dns_domains, &dns_servers);
    append_resolve_add_batch(&mut batch, &custom_failed, gw, &dns_servers);

    let summary = route_ctl::apply_route_batch_str(&batch)?;
    let late_cidrs: Vec<String> = parse_resolved_batch_output(&summary)
        .into_iter()
        .flat_map(|(_, ips)| ips.into_iter().map(|ip| format!("{}/32", ip)))
        .collect();
    if !late_cidrs.is_empty() {
        direct_routes = parse_valid_cidrs(direct_routes.into_iter().chain(late_cidrs))
            .into_iter()
            .filter(|cidr| !corp_set.contains(cidr))
            .collect();
    }

    let all_saved_routes = parse_valid_cidrs(
        direct_routes
            .iter()
            .cloned()
            .chain(corp_cidrs.iter().cloned()),
    );
    let sample_cidr = direct_routes
        .first()
        .cloned()
        .unwrap_or_else(|| all_saved_routes[0].clone());

    let st = SavedState {
        gateway: gw.to_string(),
        count: direct_routes.len(),
        sample_cidr,
        enabled_at: format_timestamp_now(),
        routes: all_saved_routes,
    };
    save_state(paths, Some(&st));
    Ok(summary)
}

pub fn run_autoswitch_daemon(paths: &AppPaths) -> ! {
    let watcher = route_ctl::RouteWatcher::open().ok();
    eprintln!(
        "[{}] chnroute autoswitch daemon started (mode={}, data_dir={})",
        format_timestamp_now(),
        if watcher.is_some() {
            "pf_route_event+30s_fallback"
        } else {
            "30s_poll_fallback"
        },
        paths.data_dir.display()
    );
    loop {
        let woken_by_event = match &watcher {
            Some(w) => w.wait_event(30_000),
            None => {
                thread::sleep(Duration::from_secs(30));
                false
            }
        };

        // 仅读 state.txt 前 3 行判断分流是否开启，未开启时零子进程开销
        let Some((saved_gw, _enabled_at, saved_sample)) = load_state_header(paths) else {
            continue;
        };

        if woken_by_event {
            // 收到内核网络事件后先防抖 1.5s，并吸收同一批突发事件（DHCP/Wi-Fi 抖动）
            thread::sleep(Duration::from_millis(1500));
            if let Some(w) = &watcher {
                w.drain();
            }
        }

        let interfaces = get_physical_interfaces();
        let Some(detected_gw) = interfaces.first().map(|i| i.gateway.clone()) else {
            continue;
        };
        if detected_gw.is_empty() {
            continue;
        }

        let gw_changed = detected_gw != saved_gw;
        let sample = if saved_sample.is_empty() {
            "1.0.1.0/24".to_string()
        } else {
            saved_sample
        };
        let route_missing = !gw_changed && !check_route_active(&sample, &saved_gw);

        if !gw_changed && !route_missing {
            continue;
        }

        // 若是由 30s 兜底触发，再防抖 1.5s 避免与正在切换的 DHCP 竞争
        if !woken_by_event {
            thread::sleep(Duration::from_millis(1500));
        }
        let Some(st_now) = load_state(paths) else {
            continue;
        };
        let interfaces_now = get_physical_interfaces();
        let Some(gw_now) = interfaces_now.first().map(|i| i.gateway.clone()) else {
            continue;
        };
        if gw_now.is_empty() {
            continue;
        }

        let reason = if gw_now != st_now.gateway {
            format!("gateway {} -> {}", st_now.gateway, gw_now)
        } else {
            format!("routes flushed on {}, restoring", gw_now)
        };
        match apply_split_direct_as_root(paths, &st_now, &gw_now) {
            Ok(summary) => {
                eprintln!(
                    "[{}] auto-switch ok ({}): {}",
                    format_timestamp_now(),
                    reason,
                    summary
                );
            }
            Err(err) => {
                eprintln!(
                    "[{}] auto-switch failed ({}): {}",
                    format_timestamp_now(),
                    reason,
                    err
                );
            }
        }

        // 排空自身写路由产生的内核事件，防止二次自触发
        if let Some(w) = &watcher {
            w.drain();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wildcard_custom_entries() {
        assert_eq!(
            normalize_wildcard_domain("*.hwwt2.com"),
            Some("*.hwwt2.com".to_string())
        );
        assert_eq!(
            normalize_wildcard_domain("  *.Sub.Hwwt2.COM  "),
            Some("*.sub.hwwt2.com".to_string())
        );
        assert_eq!(normalize_wildcard_domain("*.localhost"), None);
        assert_eq!(normalize_wildcard_domain("*."), None);
        assert_eq!(normalize_wildcard_domain("hwwt2.com"), None);

        let parsed = parse_custom_entries([
            "*.hwwt2.com",
            "code.hwwt2.com",
            "192.168.100.0/24",
            "*.HWWT2.COM",
            "invalid*",
        ]);
        assert_eq!(
            parsed,
            vec!["*.hwwt2.com", "code.hwwt2.com", "192.168.100.0/24"]
        );

        let wildcards = extract_wildcard_domains(&parsed);
        assert_eq!(wildcards, vec!["hwwt2.com"]);
    }

    #[test]
    fn test_append_split_dns_batch() {
        let mut batch = String::new();
        append_split_dns_batch(
            &mut batch,
            &["hwwt2.com".to_string(), "corp.local".to_string()],
            &["192.168.137.1".to_string(), "10.0.0.1".to_string()],
        );
        assert_eq!(
            batch,
            "dns-prune hwwt2.com corp.local\ndns-add hwwt2.com 192.168.137.1 10.0.0.1\ndns-add corp.local 192.168.137.1 10.0.0.1\n"
        );

        let mut empty_batch = String::new();
        append_split_dns_batch(&mut empty_batch, &[], &["192.168.137.1".to_string()]);
        assert_eq!(empty_batch, "dns-prune\n");
    }

    #[test]
    fn test_bundled_chnroute_valid() {
        let cidrs = parse_valid_cidrs(BUNDLED_CHNROUTE.lines());
        assert!(cidrs.len() > 1000, "bundled chnroute should have >1000 CIDRs, got {}", cidrs.len());
    }

    #[test]
    fn test_is_fake_ip() {
        assert!(is_fake_ip(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_ip(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_fake_ip(Ipv4Addr::new(172, 31, 9, 100)));
        assert!(!is_fake_ip(Ipv4Addr::new(198, 20, 0, 1)));
    }

    #[test]
    fn test_parse_resolved_batch_output() {
        let out = "ops=10 ok=10 ignored=0 elapsed_ms=12\nresolved:code.hwwt2.com=172.31.9.100,172.31.9.101\nresolved:bad.local=not-an-ip\n";
        let parsed = parse_resolved_batch_output(out);
        assert_eq!(
            parsed,
            vec![(
                "code.hwwt2.com".to_string(),
                vec!["172.31.9.100".to_string(), "172.31.9.101".to_string()]
            )]
        );
    }

    #[test]
    fn test_append_resolve_add_batch() {
        let mut batch = String::new();
        append_resolve_add_batch(
            &mut batch,
            &["code.hwwt2.com".to_string()],
            "172.30.212.1",
            &["172.31.88.15".to_string()],
        );
        assert_eq!(
            batch,
            "resolve-add code.hwwt2.com 172.30.212.1 172.31.88.15\n"
        );
    }

    #[test]
    fn test_is_valid_iface_name() {
        assert!(is_valid_iface_name("utun9"));
        assert!(is_valid_iface_name("en0"));
        assert!(is_valid_iface_name("utun10.1"));
        assert!(!is_valid_iface_name(""));
        assert!(!is_valid_iface_name("utun9\ndns-add evil.com 1.2.3.4"));
        #[cfg(target_os = "macos")]
        {
            assert!(!is_valid_iface_name("utun9 evil"));
            assert!(!is_valid_iface_name("-utun0"));
            assert!(!is_valid_iface_name("aaaaaaaaaaaaaaaaa"));
        }
    }

    #[test]
    fn test_clean_target_rejects_xss() {
        assert_eq!(clean_target("https://Baidu.com/path:443"), Some("baidu.com".to_string()));
        assert_eq!(clean_target("1.1.1.1"), Some("1.1.1.1".to_string()));
        assert_eq!(clean_target("<img src=x onerror=alert(1)>"), None);
        assert_eq!(clean_target("a.com' onclick='alert(1)"), None);
        assert_eq!(clean_target("foo\"bar.com"), None);
    }

    #[test]
    fn test_is_public_chnroute_cidr() {
        assert!(is_public_chnroute_cidr("1.0.1.0/24"));
        assert!(is_public_chnroute_cidr("114.114.114.114/32"));
        assert!(!is_public_chnroute_cidr("0.0.0.0/0"));
        assert!(!is_public_chnroute_cidr("0.0.0.0/1"));
        assert!(!is_public_chnroute_cidr("128.0.0.0/1"));
        assert!(!is_public_chnroute_cidr("10.0.0.0/8"));
        assert!(!is_public_chnroute_cidr("192.168.1.0/24"));
        assert!(!is_public_chnroute_cidr("127.0.0.0/8"));
        assert!(!is_public_chnroute_cidr("198.18.0.0/15"));
    }

    fn make_temp_app_paths(tag: &str) -> AppPaths {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!("chnroute_test_{}_{}_{}", tag, std::process::id(), ts));
        fs::create_dir_all(&dir).unwrap();
        AppPaths::from_data_dir(dir)
    }

    #[test]
    fn test_profile_migration_from_legacy_files() {
        let paths = make_temp_app_paths("migrate");
        fs::write(&paths.custom_file, "*.corp.local\n10.10.0.0/16\n").unwrap();
        fs::write(&paths.corp_file, "git.corp.local\n").unwrap();

        let store = load_profile_store(&paths);
        assert_eq!(store.active_id, "office");
        assert_eq!(store.profiles.len(), 2);
        assert_eq!(store.profiles[0].name, "公司");
        assert_eq!(
            store.profiles[0].custom_routes,
            vec!["*.corp.local", "10.10.0.0/16"]
        );
        assert_eq!(store.profiles[0].corp_routes, vec!["git.corp.local"]);
        assert_eq!(store.profiles[1].name, "家");
        assert!(store.profiles[1].custom_routes.is_empty());
        assert!(store.profiles[1].corp_routes.is_empty());
        assert!(paths.profiles_file.exists());

        let _ = fs::remove_dir_all(&paths.data_dir);
    }

    #[test]
    fn test_profile_crud_and_switch_sync() {
        let paths = make_temp_app_paths("crud");
        let _ = load_profile_store(&paths);

        // Update office & home profiles
        update_profile(
            &paths,
            "office",
            None,
            Some(vec!["*.office.internal".to_string()]),
            Some(vec![]),
            Some(String::new()),
        )
        .unwrap();
        update_profile(
            &paths,
            "home",
            None,
            Some(vec!["192.168.1.0/24".to_string()]),
            Some(vec!["git.office.internal".to_string()]),
            Some("utun9".to_string()),
        )
        .unwrap();

        // Active is still office -> custom_routes.txt should reflect office
        assert_eq!(
            load_custom_entries(&paths.custom_file),
            vec!["*.office.internal"]
        );
        assert!(load_custom_entries(&paths.corp_file).is_empty());

        // Switch to home (split is off) -> files sync to home
        let msg = switch_profile(&paths, "home", None).unwrap();
        assert!(msg.contains("家"));
        assert_eq!(
            load_custom_entries(&paths.custom_file),
            vec!["192.168.1.0/24"]
        );
        assert_eq!(
            load_custom_entries(&paths.corp_file),
            vec!["git.office.internal"]
        );

        // Create a duplicated profile from home
        let (dup_id, _) = create_profile(&paths, "出差", Some("home"), None, None, None).unwrap();
        let store = load_profile_store(&paths);
        assert_eq!(store.profiles.len(), 3);
        let dup = store.profiles.iter().find(|p| p.id == dup_id).unwrap();
        assert_eq!(dup.corp_interface, "utun9");
        assert_eq!(dup.corp_routes, vec!["git.office.internal"]);

        // Validation guards
        assert!(create_profile(&paths, "   ", None, None, None, None).is_err());
        assert!(update_profile(&paths, "home", None, None, None, Some("bad\niface".to_string())).is_err());

        // Delete down to 1 profile, then deleting the last must fail
        delete_profile(&paths, &dup_id).unwrap();
        delete_profile(&paths, "office").unwrap();
        assert!(delete_profile(&paths, "home").is_err());

        let _ = fs::remove_dir_all(&paths.data_dir);
    }
}
