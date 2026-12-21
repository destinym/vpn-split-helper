//! macOS 平台实现（保留原有 networksetup / ipconfig / route / osascript / LaunchDaemon 行为）。

use super::{PhysInterface, RouteLookup, VpnStatus};
use crate::fsutil::write_new_secure_temp_file;
use crate::network::AppPaths;
use crate::route_ctl;
use std::collections::HashSet;
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

const DAEMON_LABEL: &str = "com.chnroute.gui.autoswitch";
const DAEMON_PLIST_PATH: &str = "/Library/LaunchDaemons/com.chnroute.gui.autoswitch.plist";
const DAEMON_HELPER_DIR: &str = "/Library/PrivilegedHelperTools";
const DAEMON_HELPER_PATH: &str = "/Library/PrivilegedHelperTools/com.chnroute.gui.autoswitch";
const DAEMON_LOG_DIR: &str = "/var/log/chnroute-gui";
const DAEMON_LOG_PATH: &str = "/var/log/chnroute-gui/daemon.log";

pub fn default_data_dir() -> PathBuf {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".chnroute-gui")
}

pub fn is_valid_iface_name(iface: &str) -> bool {
    if iface.is_empty() || iface.len() > 16 {
        return false;
    }
    let mut chars = iface.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

pub fn is_tunnel_iface(iface: &str) -> bool {
    iface.starts_with("utun")
        || iface.starts_with("ppp")
        || iface.starts_with("ipsec")
        || iface.starts_with("tun")
}

pub fn format_timestamp_now() -> String {
    Command::new("/bin/date")
        .arg("+%Y-%m-%d %H:%M:%S")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "未知".to_string())
}

pub fn format_file_mtime(path: &Path) -> String {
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

pub fn get_physical_interfaces() -> Vec<PhysInterface> {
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

pub fn get_physical_dns_servers(phys_ifaces: &[PhysInterface], gw: &str) -> Vec<String> {
    let mut servers = Vec::new();
    let mut seen = HashSet::new();

    let target_iface = phys_ifaces
        .iter()
        .find(|i| i.gateway == gw)
        .or_else(|| phys_ifaces.first());

    if let Some(iface) = target_iface {
        if let Ok(out) = Command::new("/usr/sbin/ipconfig")
            .args(["getoption", &iface.device, "domain_name_server"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for token in text.split(|c: char| c.is_whitespace() || c == ',') {
                    let t = token.trim();
                    if let Ok(ip) = t.parse::<Ipv4Addr>() {
                        let s = ip.to_string();
                        if seen.insert(s.clone()) {
                            servers.push(s);
                        }
                    }
                }
            }
        }

        if servers.is_empty() && !iface.name.is_empty() {
            if let Ok(out) = Command::new("/usr/sbin/networksetup")
                .args(["-getdnsservers", &iface.name])
                .output()
            {
                if out.status.success() {
                    let text = String::from_utf8_lossy(&out.stdout);
                    for line in text.lines() {
                        let t = line.trim();
                        if let Ok(ip) = t.parse::<Ipv4Addr>() {
                            let s = ip.to_string();
                            if seen.insert(s.clone()) {
                                servers.push(s);
                            }
                        }
                    }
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

fn is_private_route_dest(dest: &str) -> bool {
    let base = dest.split('/').next().unwrap_or(dest);
    if base == "10" || base.starts_with("10.") || base.starts_with("192.168") {
        return true;
    }
    if let Some(rest) = base.strip_prefix("172.") {
        if let Some(second) = rest.split('.').next().and_then(|s| s.parse::<u8>().ok()) {
            if (16..=31).contains(&second) {
                return true;
            }
        }
    }
    false
}

pub fn detect_vpn_status() -> VpnStatus {
    let mut vpn_ifaces = Vec::new();
    let mut corp_candidates = Vec::new();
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
                && is_tunnel_iface(iface)
            {
                let s = iface.to_string();
                if !vpn_ifaces.contains(&s) {
                    vpn_ifaces.push(s);
                }
            } else if is_tunnel_iface(iface) && is_private_route_dest(dest) {
                let s = iface.to_string();
                if !corp_candidates.contains(&s) {
                    corp_candidates.push(s);
                }
            }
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
    let out = match Command::new("/sbin/route").args(["-n", "get", ip]).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).to_string(),
        Ok(o) => {
            return Err(format!(
                "路由查询失败：{}",
                String::from_utf8_lossy(&o.stderr).trim()
            ));
        }
        Err(e) => return Err(format!("路由查询失败：{}", e)),
    };

    let mut iface = String::new();
    let mut gateway = String::new();
    let mut dest = String::new();
    let mut mask = String::new();
    for line in out.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("interface:") {
            iface = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("gateway:") {
            gateway = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("destination:") {
            dest = v.trim().to_string();
        } else if let Some(v) = t.strip_prefix("mask:") {
            mask = v.trim().to_string();
        }
    }
    Ok(RouteLookup {
        iface,
        gateway,
        dest,
        mask,
    })
}

pub fn has_managed_resolvers() -> bool {
    let Ok(entries) = fs::read_dir("/etc/resolver") else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if let Ok(content) = fs::read_to_string(&path) {
                if content.starts_with("# managed by chnroute-gui") {
                    return true;
                }
            }
        }
    }
    false
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn applescript_escape(s: &str) -> Result<String, String> {
    if s.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("命令或路径包含非法控制字符，已拒绝执行".to_string());
    }
    Ok(s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn run_admin_shell(shell_cmd: &str) -> Result<String, String> {
    let escaped = applescript_escape(shell_cmd)?;
    let osa_cmd = format!("do shell script \"{}\" with administrator privileges", escaped);
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", &osa_cmd])
        .output();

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

pub fn run_admin_route_batch(batch_body: &str) -> Result<String, String> {
    let exe_path =
        env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径：{}", e))?;
    let batch_sha256 = route_ctl::sha256_hex(batch_body.as_bytes());
    let tmp_path = write_new_secure_temp_file("chnroute_rs", "batch", batch_body.as_bytes())?;

    let shell_cmd = format!(
        "{} --apply-route-batch {} --sha256 {}",
        shell_single_quote(&exe_path.to_string_lossy()),
        shell_single_quote(&tmp_path.to_string_lossy()),
        shell_single_quote(&batch_sha256),
    );
    let res = run_admin_shell(&shell_cmd);
    let _ = fs::remove_file(&tmp_path);
    res
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub fn daemon_status() -> (bool, bool) {
    let installed = Path::new(DAEMON_PLIST_PATH).exists();
    if !installed {
        return (false, false);
    }
    let running = Command::new("/bin/launchctl")
        .args(["print", &format!("system/{}", DAEMON_LABEL)])
        .output()
        .map(|o| {
            o.status.success()
                && String::from_utf8_lossy(&o.stdout).contains("state = running")
        })
        .unwrap_or(false);
    (true, running)
}

pub fn install_daemon(paths: &AppPaths) -> Result<String, String> {
    let exe_path =
        env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径：{}", e))?;
    let exe_bytes =
        fs::read(&exe_path).map_err(|e| format!("读取当前可执行文件失败：{}", e))?;
    let exe_sha256 = route_ctl::sha256_hex(&exe_bytes);

    let canonical_data_dir = paths
        .data_dir
        .canonicalize()
        .unwrap_or_else(|_| paths.data_dir.clone());
    let data_dir_str = canonical_data_dir.to_string_lossy().to_string();
    if data_dir_str.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err("数据目录路径包含非法控制字符".to_string());
    }

    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>--daemon</string>
        <string>--data-dir</string>
        <string>{data_dir}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#,
        label = DAEMON_LABEL,
        exe = xml_escape(DAEMON_HELPER_PATH),
        data_dir = xml_escape(&data_dir_str),
        log = xml_escape(DAEMON_LOG_PATH),
    );

    let plist_sha256 = route_ctl::sha256_hex(plist.as_bytes());
    let tmp_plist = write_new_secure_temp_file("chnroute_daemon", "plist", plist.as_bytes())?;

    let helper_tmp = format!("{}.tmp", DAEMON_HELPER_PATH);
    let plist_tmp = format!("{}.tmp", DAEMON_PLIST_PATH);

    let cmd = format!(
        "/bin/mkdir -p {helper_dir} {log_dir} \
&& /usr/sbin/chown root:wheel {helper_dir} {log_dir} \
&& /bin/chmod 755 {helper_dir} {log_dir} \
&& /bin/cp {src_exe} {helper_tmp} \
&& /usr/sbin/chown root:wheel {helper_tmp} \
&& /bin/chmod 755 {helper_tmp} \
&& [ \"$(/usr/bin/shasum -a 256 {helper_tmp} | /usr/bin/awk '{{print $1}}')\" = {exe_sha} ] \
&& (/usr/bin/codesign --verify --strict {helper_tmp} >/dev/null 2>&1 || (/usr/bin/codesign --force --sign - --identifier {label_q} {helper_tmp} && /usr/sbin/chown root:wheel {helper_tmp} && /bin/chmod 755 {helper_tmp})) \
&& /bin/mv -f {helper_tmp} {helper_dst} \
&& /bin/cp {src_plist} {plist_tmp} \
&& /usr/sbin/chown root:wheel {plist_tmp} \
&& /bin/chmod 644 {plist_tmp} \
&& [ \"$(/usr/bin/shasum -a 256 {plist_tmp} | /usr/bin/awk '{{print $1}}')\" = {plist_sha} ] \
&& /bin/mv -f {plist_tmp} {plist_dst} \
&& (/bin/launchctl bootout system/{label} >/dev/null 2>&1 || true) \
&& /bin/launchctl bootstrap system {plist_dst} \
&& (/bin/launchctl kickstart -k system/{label} >/dev/null 2>&1 || true)",
        helper_dir = shell_single_quote(DAEMON_HELPER_DIR),
        log_dir = shell_single_quote(DAEMON_LOG_DIR),
        src_exe = shell_single_quote(&exe_path.to_string_lossy()),
        helper_tmp = shell_single_quote(&helper_tmp),
        helper_dst = shell_single_quote(DAEMON_HELPER_PATH),
        exe_sha = shell_single_quote(&exe_sha256),
        src_plist = shell_single_quote(&tmp_plist.to_string_lossy()),
        plist_tmp = shell_single_quote(&plist_tmp),
        plist_dst = shell_single_quote(DAEMON_PLIST_PATH),
        plist_sha = shell_single_quote(&plist_sha256),
        label_q = shell_single_quote(DAEMON_LABEL),
        label = DAEMON_LABEL,
    );

    let res = run_admin_shell(&cmd);
    let _ = fs::remove_file(&tmp_plist);
    res?;

    Ok("已开启「切网自动切换」后台守护，后续切换 Wi-Fi / 热点时将自动免密更新路由".to_string())
}

pub fn uninstall_daemon() -> Result<String, String> {
    let cmd = format!(
        "(/bin/launchctl bootout system/{label} >/dev/null 2>&1 || true) && /bin/rm -f {dst} {helper}",
        label = DAEMON_LABEL,
        dst = shell_single_quote(DAEMON_PLIST_PATH),
        helper = shell_single_quote(DAEMON_HELPER_PATH),
    );
    run_admin_shell(&cmd)?;
    Ok("已停用并卸载「切网自动切换」后台守护".to_string())
}

pub fn icmp_ping_ms(ip: &str) -> Option<f64> {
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

pub fn http_get_text(url: &str) -> Result<String, String> {
    let out = Command::new("/usr/bin/curl")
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
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

pub fn open_url(url: &str) -> Result<(), String> {
    Command::new("/usr/bin/open")
        .args(["--", url])
        .spawn()
        .map_err(|e| format!("打开链接失败：{}", e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_applescript_escape_rejects_newlines() {
        assert!(applescript_escape("echo 'hello'").is_ok());
        assert!(applescript_escape("echo \"hi\"\nrm -rf /").is_err());
        assert!(applescript_escape("echo hi\r").is_err());
    }
}
