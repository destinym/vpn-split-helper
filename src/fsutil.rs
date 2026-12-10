//! 跨平台的安全文件操作工具：
//! - macOS：使用 `O_NOFOLLOW` + 0600/0644 权限位 + `fchown`，防止符号链接攻击；
//! - Windows：使用独占共享模式打开，避免读取/写入过程中被其他进程篡改。

use std::env;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;

#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x1;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 生成 64 位随机值（macOS 使用 `arc4random_buf`，Windows 使用 `RtlGenRandom`）。
pub fn random_u64() -> u64 {
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn arc4random_buf(buf: *mut core::ffi::c_void, nbytes: usize);
        }
        let mut buf = [0u8; 8];
        unsafe {
            arc4random_buf(buf.as_mut_ptr().cast(), buf.len());
        }
        return u64::from_ne_bytes(buf);
    }

    #[cfg(windows)]
    {
        #[link(name = "advapi32")]
        extern "system" {
            fn SystemFunction036(buf: *mut core::ffi::c_void, len: u32) -> u8;
        }
        let mut buf = [0u8; 8];
        let ok = unsafe { SystemFunction036(buf.as_mut_ptr().cast(), buf.len() as u32) };
        if ok != 0 {
            return u64::from_ne_bytes(buf);
        }
    }

    #[allow(unreachable_code)]
    {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        ts.rotate_left(17) ^ ((std::process::id() as u64) << 32) ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15)
    }
}

/// 只读打开文件（拒绝跟随符号链接 / 拒绝并发写入）。
pub fn open_read_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "macos")]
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
        #[cfg(target_os = "macos")]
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

/// 原子写入文件（临时文件 `create_new` + `sync_all` + `fchown` + `rename`），防止符号链接覆写与半写损坏。
pub fn write_atomic(path: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "目标文件路径缺少父目录")
    })?;
    let dir_meta = fs::symlink_metadata(parent)?;
    if !dir_meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "目标父目录不是有效目录",
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let pid = std::process::id();
    for _ in 0..8u32 {
        let rand = random_u64();
        let tmp_path = parent.join(format!(".{}.{}.{:016x}.tmp", file_name, pid, rand));
        match create_new_file(&tmp_path, mode) {
            Ok(mut file) => {
                if let Err(e) = file.write_all(content) {
                    drop(file);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
                let _ = file.sync_all();
                chown_like(&file, &dir_meta);
                drop(file);
                if let Err(e) = fs::rename(&tmp_path, path) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(e);
                }
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "创建原子临时文件失败：重试次数已用尽",
    ))
}

pub fn write_new_secure_temp_file(prefix: &str, ext: &str, content: &[u8]) -> Result<PathBuf, String> {
    let pid = std::process::id();
    for _ in 0..8u32 {
        let rand = random_u64();
        let path = env::temp_dir().join(format!("{}_{}_{:016x}.{}", prefix, pid, rand, ext));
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

/// 生成一个带高熵随机后缀的临时文件路径（不创建文件），用于提权子进程回写输出。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn unique_temp_path(prefix: &str, ext: &str) -> PathBuf {
    env::temp_dir().join(format!(
        "{}_{}_{:016x}.{}",
        prefix,
        std::process::id(),
        random_u64(),
        ext
    ))
}
