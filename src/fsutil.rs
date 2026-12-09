//! 跨平台的安全文件操作工具：
//! - macOS：使用 `O_NOFOLLOW` + 0600/0644 权限位 + `fchown`，防止符号链接攻击；
//! - Windows：使用独占共享模式打开，避免读取/写入过程中被其他进程篡改。

use std::env;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

#[cfg(unix)]
const O_NOFOLLOW: i32 = 0x0100;

#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x1;

/// 只读打开文件（拒绝跟随符号链接 / 拒绝并发写入）。
pub fn open_read_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW);
    #[cfg(windows)]
    opts.share_mode(FILE_SHARE_READ);
    opts.open(path)
}

pub fn read_to_string_nofollow(path: &Path) -> io::Result<String> {
    let mut file = open_read_nofollow(path)?;
    let mut s = String::new();
    file.read_to_string(&mut s)?;
    Ok(s)
}

/// 以 `create_new` 方式创建新文件（拒绝覆盖已存在文件 / 符号链接）。
/// `mode` 仅在 Unix 上生效。
#[cfg_attr(windows, allow(unused_variables))]
pub fn create_new_file(path: &Path, mode: u32) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.custom_flags(O_NOFOLLOW);
        opts.mode(mode);
    }
    opts.open(path)
}

/// 将已打开文件的属主改为与 `dir_meta` 相同（Unix 下守护进程以 root 写文件时使用），Windows 下为空操作。
#[cfg_attr(windows, allow(unused_variables))]
pub fn chown_like(file: &File, dir_meta: &Metadata) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn fchown(fd: i32, owner: u32, group: u32) -> i32;
        }
        unsafe {
            let _ = fchown(file.as_raw_fd(), dir_meta.uid(), dir_meta.gid());
        }
    }
}

pub fn write_new_secure_temp_file(prefix: &str, ext: &str, content: &[u8]) -> Result<PathBuf, String> {
    let pid = std::process::id();
    for attempt in 0..8u32 {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = env::temp_dir().join(format!("{}_{}_{}_{}.{}", prefix, pid, ts, attempt, ext));
        match create_new_file(&path, 0o600) {
            Ok(mut file) => {
                file.write_all(content)
                    .map_err(|e| format!("写入临时文件失败：{}", e))?;
                let _ = file.sync_all();
                return Ok(path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("创建安全临时文件失败：{}", e)),
        }
    }
    Err("创建安全临时文件失败：重试次数已用尽".to_string())
}

/// 生成一个尚不存在的临时文件路径（不创建文件），用于提权子进程回写输出。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn unique_temp_path(prefix: &str, ext: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    env::temp_dir().join(format!("{}_{}_{}.{}", prefix, std::process::id(), ts, ext))
}
