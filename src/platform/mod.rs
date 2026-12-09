//! 跨平台系统适配层：将 macOS 与 Windows 的网卡枚举、路由查询、提权、守护进程与测速逻辑隔离。

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(windows)]
pub use windows::*;

#[derive(Clone, Debug)]
pub struct PhysInterface {
    pub device: String,
    pub name: String,
    pub ip: String,
    pub gateway: String,
}

#[derive(Clone, Debug)]
pub struct VpnStatus {
    pub active: bool,
    pub interfaces: Vec<String>,
    pub corp_interfaces: Vec<String>,
    pub default_interface: String,
    pub default_gateway: String,
}

#[derive(Clone, Debug)]
pub struct RouteLookup {
    pub iface: String,
    pub gateway: String,
    pub dest: String,
    pub mask: String,
}

/// 将 Unix 秒级时间戳格式化为 `YYYY-MM-DD HH:MM:SS`（UTC，用于无 `/bin/date` 平台）。
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn format_unix_secs_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        y, m, d, hour, min, sec
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_unix_secs_utc() {
        assert_eq!(format_unix_secs_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_unix_secs_utc(1_700_000_000), "2023-11-14 22:13:20");
    }
}
