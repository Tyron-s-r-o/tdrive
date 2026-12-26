// SPDX-License-Identifier: Apache-2.0
//! The input layer: a small abstraction over "a place that holds entries".
//!
//! Implementations: ZIP files ([`ZipSource`]) and already-extracted directories
//! ([`DirSource`]). Nothing is extracted to disk and no archive is loaded into
//! memory; ZIP central directories are read, entry bytes are streamed.
//! Inputs are never modified.

use crate::error::ArchiveError;
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// One entry of an archive as reported by [`Archive::list`].
#[derive(Debug, Clone)]
pub struct RawEntry {
    /// Entry path exactly as stored in the archive (`/` separated).
    pub path: String,
    /// Uncompressed size in bytes (as declared).
    pub size: u64,
    /// Modification time as seconds since the epoch, if known.
    pub mtime: Option<i64>,
    /// True if `mtime` is a real instant. ZIP stores local wall-clock time of
    /// an unknown zone, so ZIP entries report `false`.
    pub mtime_is_instant: bool,
    /// CRC-32 of the content when the container stores it (ZIP).
    pub crc32: Option<u32>,
    /// Opaque handle passed back to [`Archive::open`].
    pub handle: u64,
    /// Entry is a directory.
    pub is_dir: bool,
    /// Entry is a symbolic link (never followed).
    pub is_symlink: bool,
    /// Entry is encrypted (cannot be read).
    pub encrypted: bool,
}

/// A readable container of entries.
pub trait Archive {
    /// Stable identifier used in the plan (`FileRef::archive`).
    fn id(&self) -> &str;
    /// Visit every entry. On error the entries already visited are still valid
    /// and the archive is reported as incomplete.
    fn list(&mut self, visit: &mut dyn FnMut(RawEntry)) -> Result<(), ArchiveError>;
    /// Open an entry for streaming (`path` and `handle` as reported by [`list`](Archive::list)). Reading to the end verifies the content
    /// checksum where the container has one.
    fn open<'a>(&'a mut self, path: &str, handle: u64) -> Result<Box<dyn Read + 'a>, ArchiveError>;
    /// Open an entry knowing only its path: what an importer has when it
    /// follows a [`FileRef`](crate::plan::FileRef) from a plan.
    fn open_by_path<'a>(&'a mut self, path: &str) -> Result<Box<dyn Read + 'a>, ArchiveError>;
    /// Drop cached state (for example a parsed central directory).
    fn release(&mut self) {}
}

type Opener<R> = Box<dyn Fn() -> std::io::Result<R>>;

/// A ZIP archive read through `Read + Seek`.
pub struct ZipSource<R: Read + Seek> {
    id: String,
    opener: Opener<R>,
    archive: Option<zip::ZipArchive<R>>,
}

impl<R: Read + Seek> ZipSource<R> {
    /// Build from a function that opens a fresh reader.
    pub fn new(id: impl Into<String>, opener: impl Fn() -> std::io::Result<R> + 'static) -> Self {
        ZipSource { id: id.into(), opener: Box::new(opener), archive: None }
    }

    fn archive(&mut self) -> Result<&mut zip::ZipArchive<R>, ArchiveError> {
        if self.archive.is_none() {
            let r = (self.opener)()?;
            self.archive =
                Some(zip::ZipArchive::new(r).map_err(|e| {
                    ArchiveError(format!("cannot read ZIP central directory: {e}"))
                })?);
        }
        Ok(self.archive.as_mut().expect("just set"))
    }
}

impl ZipSource<BufReader<File>> {
    /// Open a ZIP file on disk.
    pub fn from_path(id: impl Into<String>, path: impl AsRef<Path>) -> Self {
        let p: PathBuf = path.as_ref().to_path_buf();
        ZipSource::new(id, move || Ok(BufReader::with_capacity(256 * 1024, File::open(&p)?)))
    }
}

impl ZipSource<Cursor<Arc<[u8]>>> {
    /// A ZIP held in memory (tests, small inputs).
    pub fn from_bytes(id: impl Into<String>, bytes: Vec<u8>) -> Self {
        let data: Arc<[u8]> = bytes.into();
        ZipSource::new(id, move || Ok(Cursor::new(Arc::clone(&data))))
    }
}

fn dos_to_epoch(dt: zip::DateTime) -> Option<i64> {
    if !dt.is_valid() {
        return None;
    }
    Some(crate::datetime::epoch_secs(
        i64::from(dt.year()),
        u32::from(dt.month()),
        u32::from(dt.day()),
        u32::from(dt.hour()),
        u32::from(dt.minute()),
        u32::from(dt.second()),
    ))
}

impl<R: Read + Seek> Archive for ZipSource<R> {
    fn id(&self) -> &str {
        &self.id
    }

    fn list(&mut self, visit: &mut dyn FnMut(RawEntry)) -> Result<(), ArchiveError> {
        let a = self.archive()?;
        let mut failed = 0usize;
        let mut first_err = String::new();
        for i in 0..a.len() {
            match a.by_index_raw(i) {
                Ok(f) => {
                    let path = match f.name() {
                        Ok(n) => n.into_owned(),
                        Err(_) => String::from_utf8_lossy(f.name_raw()).into_owned(),
                    };
                    visit(RawEntry {
                        path,
                        size: f.size(),
                        mtime: f.last_modified().and_then(dos_to_epoch),
                        mtime_is_instant: false,
                        crc32: Some(f.crc32()),
                        handle: i as u64,
                        is_dir: f.is_dir(),
                        is_symlink: f.is_symlink(),
                        encrypted: f.encrypted(),
                    });
                }
                Err(e) => {
                    failed += 1;
                    if first_err.is_empty() {
                        first_err = format!("entry #{i}: {e}");
                    }
                }
            }
        }
        if failed > 0 {
            return Err(ArchiveError(format!(
                "{failed} entries could not be read (first: {first_err})"
            )));
        }
        Ok(())
    }

    fn open<'a>(
        &'a mut self,
        _path: &str,
        handle: u64,
    ) -> Result<Box<dyn Read + 'a>, ArchiveError> {
        let a = self.archive()?;
        let f = a.by_index(handle as usize).map_err(|e| ArchiveError(e.to_string()))?;
        Ok(Box::new(f))
    }

    fn open_by_path<'a>(&'a mut self, path: &str) -> Result<Box<dyn Read + 'a>, ArchiveError> {
        let a = self.archive()?;
        let f = a.by_name(path).map_err(|e| ArchiveError(format!("{path}: {e}")))?;
        Ok(Box::new(f))
    }

    fn release(&mut self) {
        self.archive = None;
    }
}

/// An extracted directory tree. Symbolic links are reported, never followed.
pub struct DirSource {
    id: String,
    root: PathBuf,
}

impl DirSource {
    /// Read-only view of `root`.
    pub fn new(id: impl Into<String>, root: impl Into<PathBuf>) -> Self {
        DirSource { id: id.into(), root: root.into() }
    }
}

impl Archive for DirSource {
    fn id(&self) -> &str {
        &self.id
    }

    fn list(&mut self, visit: &mut dyn FnMut(RawEntry)) -> Result<(), ArchiveError> {
        let mut stack = vec![self.root.clone()];
        let mut errors = Vec::new();
        while let Some(dir) = stack.pop() {
            let rd = match std::fs::read_dir(&dir) {
                Ok(r) => r,
                Err(e) => {
                    errors.push(format!("{}: {e}", dir.display()));
                    continue;
                }
            };
            let mut children: Vec<_> = rd.filter_map(|e| e.ok()).collect();
            children.sort_by_key(|e| e.file_name());
            for ent in children {
                let path = ent.path();
                let Ok(ft) = ent.file_type() else { continue };
                let rel = path
                    .strip_prefix(&self.root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('\\', "/");
                if ft.is_dir() {
                    stack.push(path);
                    continue;
                }
                let (size, mtime) = match ent.metadata() {
                    Ok(m) => (
                        m.len(),
                        m.modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs() as i64),
                    ),
                    Err(_) => (0, None),
                };
                let handle = 0;
                visit(RawEntry {
                    path: rel,
                    size,
                    mtime,
                    mtime_is_instant: true,
                    crc32: None,
                    handle,
                    is_dir: false,
                    is_symlink: ft.is_symlink(),
                    encrypted: false,
                });
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ArchiveError(format!("unreadable directories: {}", errors.join("; "))))
        }
    }

    fn open<'a>(
        &'a mut self,
        path: &str,
        _handle: u64,
    ) -> Result<Box<dyn Read + 'a>, ArchiveError> {
        let mut p = self.root.clone();
        p.extend(path.split('/'));
        Ok(Box::new(BufReader::with_capacity(128 * 1024, File::open(p)?)))
    }

    fn open_by_path<'a>(&'a mut self, path: &str) -> Result<Box<dyn Read + 'a>, ArchiveError> {
        self.open(path, 0)
    }
}

/// Result of turning command-line style paths into archives.
pub struct Discovered {
    /// Archives, sorted by id.
    pub archives: Vec<Box<dyn Archive>>,
    /// Paths that were skipped, with the reason (for example `.tgz` files).
    pub unsupported: Vec<(String, String)>,
}

/// Turn paths into archives. A `.zip` file is a [`ZipSource`]; a directory is a
/// [`DirSource`], unless it holds `.zip` files directly and no `Takeout`
/// folder, in which case each zip is a part. Ids are the file or directory
/// name, or the full path when names would collide.
pub fn discover(paths: &[PathBuf]) -> std::io::Result<Discovered> {
    let mut candidates: Vec<(PathBuf, bool)> = Vec::new(); // (path, is_zip)
    let mut unsupported = Vec::new();
    for p in paths {
        let meta = std::fs::metadata(p)?;
        if meta.is_dir() {
            let mut zips = Vec::new();
            let mut has_takeout = false;
            for e in std::fs::read_dir(p)?.filter_map(|e| e.ok()) {
                let n = e.file_name().to_string_lossy().to_lowercase();
                let is_file = e.file_type().map(|t| t.is_file()).unwrap_or(false);
                if is_file && n.ends_with(".zip") {
                    zips.push(e.path());
                } else if is_file
                    && (n.ends_with(".tgz") || n.ends_with(".tar.gz") || n.ends_with(".tar"))
                {
                    unsupported.push((
                        e.path().to_string_lossy().into_owned(),
                        "tar/tgz archives are not supported; request ZIP in Takeout".into(),
                    ));
                } else if n == "takeout" {
                    has_takeout = true;
                }
            }
            if !zips.is_empty() && !has_takeout {
                zips.sort();
                candidates.extend(zips.into_iter().map(|z| (z, true)));
            } else {
                candidates.push((p.clone(), false));
            }
        } else {
            let n = p.to_string_lossy().to_lowercase();
            if n.ends_with(".zip") {
                candidates.push((p.clone(), true));
            } else {
                unsupported.push((
                    p.to_string_lossy().into_owned(),
                    "not a .zip file or directory".into(),
                ));
            }
        }
    }
    let name_of = |p: &Path| {
        p.file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| p.to_string_lossy().into_owned())
    };
    let mut counts = std::collections::HashMap::new();
    for (p, _) in &candidates {
        *counts.entry(name_of(p)).or_insert(0usize) += 1;
    }
    let mut archives: Vec<Box<dyn Archive>> = Vec::new();
    for (p, is_zip) in candidates {
        let n = name_of(&p);
        let id = if counts[&n] > 1 {
            std::fs::canonicalize(&p).unwrap_or(p.clone()).to_string_lossy().into_owned()
        } else {
            n
        };
        archives.push(if is_zip {
            Box::new(ZipSource::from_path(id, &p))
        } else {
            Box::new(DirSource::new(id, &p))
        });
    }
    archives.sort_by(|a, b| a.id().cmp(b.id()));
    unsupported.sort();
    Ok(Discovered { archives, unsupported })
}

/// Normalise an archive path for logical use. Returns `Err(reason)` for paths
/// that must never be used (absolute, parent references, NUL, drive letters).
pub fn normalize_path(raw: &str) -> Result<String, &'static str> {
    if raw.contains('\0') {
        return Err("path contains NUL");
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err("absolute path");
    }
    let b = raw.as_bytes();
    if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        return Err("drive-letter path");
    }
    let mut parts = Vec::new();
    for c in raw.split('/') {
        match c {
            "" | "." => {}
            ".." => return Err("parent-directory reference"),
            c => parts.push(c),
        }
    }
    if parts.is_empty() {
        return Err("empty path");
    }
    Ok(parts.join("/"))
}

/// Report on a group of numbered Takeout ZIP parts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PartGroup {
    /// Shared name prefix, for example `takeout-20240101T000000Z`.
    pub prefix: String,
    /// Part numbers present.
    pub present: Vec<u32>,
    /// Part numbers below the highest present one that are absent.
    pub missing: Vec<u32>,
}

/// Parse `takeout-<stamp>[-<job>]-<NNN>.zip` into (prefix, part number).
pub fn parse_part_name(id: &str) -> Option<(String, u32)> {
    let name = id.rsplit(['/', '\\']).next()?;
    let lower = name.to_lowercase();
    let stem = lower.strip_suffix(".zip")?;
    if !stem.starts_with("takeout-") {
        return None;
    }
    let (prefix, num) = stem.rsplit_once('-')?;
    if num.is_empty()
        || num.len() > 5
        || !num.bytes().all(|b| b.is_ascii_digit())
        || prefix == "takeout"
    {
        return None;
    }
    Some((prefix.to_string(), num.parse().ok()?))
}

/// Find gaps in numbered parts. Only gaps below the highest present number can
/// be detected; a missing last part is invisible.
pub fn analyse_parts(ids: &[&str]) -> Vec<PartGroup> {
    let mut groups: std::collections::BTreeMap<String, Vec<u32>> = Default::default();
    for id in ids {
        if let Some((p, n)) = parse_part_name(id) {
            groups.entry(p).or_default().push(n);
        }
    }
    groups
        .into_iter()
        .map(|(prefix, mut present)| {
            present.sort_unstable();
            present.dedup();
            let max = present.last().copied().unwrap_or(0);
            let missing = (1..=max).filter(|n| !present.contains(n)).collect();
            PartGroup { prefix, present, missing }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_names() {
        assert_eq!(
            parse_part_name("takeout-20240101T000000Z-001.zip"),
            Some(("takeout-20240101t000000z".into(), 1))
        );
        assert_eq!(
            parse_part_name("takeout-20240101T000000Z-3-012.zip"),
            Some(("takeout-20240101t000000z-3".into(), 12))
        );
        assert_eq!(parse_part_name("photos.zip"), None);
        assert_eq!(parse_part_name("takeout-001.zip"), None);
    }

    #[test]
    fn gaps() {
        let g = analyse_parts(&[
            "takeout-1-001.zip",
            "takeout-1-004.zip",
            "takeout-1-002.zip",
            "other.zip",
        ]);
        assert_eq!(g.len(), 1);
        assert_eq!(g[0].missing, vec![3]);
    }

    #[test]
    fn paths() {
        assert_eq!(normalize_path("a//b/./c").unwrap(), "a/b/c");
        assert!(normalize_path("../x").is_err());
        assert!(normalize_path("/x").is_err());
        assert!(normalize_path("a/../b").is_err());
        assert!(normalize_path("C:/x").is_err());
    }
}
