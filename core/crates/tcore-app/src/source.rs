// SPDX-License-Identifier: Apache-2.0
//! Opening a local file another program named: the app checked the path, but whoever
//! named it may swap a directory for a symlink before the core opens it, and a sandboxed app
//! would then read its own files into a folder that program may read. With
//! [`SourceRule::NoSymlinks`] the kernel refuses a symlink in any part of the path, and
//! everything is read from that one descriptor.

use std::fs::File;
use std::io::{Read as _, Seek as _, Write as _};
use std::path::Path;

use crate::error::{AppError, AppResult};

/// How a local source is opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceRule {
    /// As the system does (a file the person chose).
    #[default]
    Any,
    /// Refuse a symlink anywhere in the path. The path must be a real one (`/private/var`, not
    /// `/var`). Apple platforms only; an error elsewhere.
    NoSymlinks,
}

/// Opens a regular file refusing symlinks in every component of `path`.
///
/// # Errors
///
/// [`AppError::LocalFile`] (also for a symlink), [`AppError::InvalidInput`] for something else
/// than a file and on other platforms.
#[cfg(target_vendor = "apple")]
pub(crate) fn open_no_symlinks(path: &Path) -> AppResult<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    /// `<sys/fcntl.h>`.
    const O_NOFOLLOW_ANY: i32 = 0x2000_0000;
    /// A named pipe must not block the open.
    const O_NONBLOCK: i32 = 0x0000_0004;
    if !path.is_absolute() {
        return Err(AppError::InvalidInput("not an absolute path".into()));
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_ANY | O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(AppError::InvalidInput("not a file".into()));
    }
    Ok(file)
}

/// See the Apple version: not available here.
#[cfg(not(target_vendor = "apple"))]
pub(crate) fn open_no_symlinks(_path: &Path) -> AppResult<File> {
    Err(AppError::InvalidInput("a source without symlinks is not supported here".into()))
}

/// Copies an open file to `dest` (which must not exist): a clone on the same APFS volume (no
/// extra space), else a copy. Returns the bytes in `dest`.
pub(crate) fn copy_open(file: &mut File, dest: &Path) -> std::io::Result<u64> {
    #[cfg(target_vendor = "apple")]
    if rustix::fs::fclonefileat(&*file, rustix::fs::CWD, dest, rustix::fs::CloneFlags::empty())
        .is_ok()
    {
        return Ok(std::fs::metadata(dest)?.len());
    }
    file.seek(std::io::SeekFrom::Start(0))?;
    let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(dest)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(total);
        }
        out.write_all(&buf[..n])?;
        total += n as u64;
    }
}

#[cfg(all(test, target_vendor = "apple"))]
mod tests {
    use super::*;

    #[test]
    fn symlinks_are_refused_anywhere_and_an_open_file_is_cloned() {
        let dir = std::fs::canonicalize(std::env::temp_dir())
            .unwrap()
            .join(format!("tcore-source-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::fs::write(dir.join("real/a.txt"), b"inside").unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        std::os::unix::fs::symlink(dir.join("real/a.txt"), dir.join("a-link")).unwrap();
        assert!(matches!(open_no_symlinks(&dir.join("link/a.txt")), Err(AppError::LocalFile(_))));
        assert!(matches!(open_no_symlinks(&dir.join("a-link")), Err(AppError::LocalFile(_))));
        assert!(matches!(open_no_symlinks(&dir.join("real")), Err(AppError::InvalidInput(_))));
        let mut f = open_no_symlinks(&dir.join("real/a.txt")).unwrap();
        // Swapped after the open: the descriptor still names the checked file.
        std::fs::remove_file(dir.join("real/a.txt")).unwrap();
        std::fs::write(dir.join("real/a.txt"), b"other").unwrap();
        assert_eq!(copy_open(&mut f, &dir.join("copy")).unwrap(), 6);
        assert_eq!(std::fs::read(dir.join("copy")).unwrap(), b"inside");
        assert!(copy_open(&mut f, &dir.join("copy")).is_err(), "never over a file");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
