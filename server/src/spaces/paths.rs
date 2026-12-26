// SPDX-License-Identifier: AGPL-3.0-or-later
//! The only code that turns a shared-album request into a path on an owner's box.
//!
//! On an own Storage Box the album key is a key of the main account: the box cannot restrict it,
//! so the restriction lives here, in one small module that is easy to audit and is property
//! tested. Every path the server opens on a box for albums comes from these functions:
//!
//! - roots ([`valid_root`]) are relative paths of plain components (`[A-Za-z0-9._-]`, never `.`
//!   or `..`, no leading `/`, no `~`), set when the key is enabled and checked again on use;
//! - object names must match the album grammar (`tcore_space::names`): `c-<32 hex>.s<k>`,
//!   `head`, `inbox/c-<32 hex>.s<k>`; nothing else is ever joined to a root, so `..`, absolute
//!   paths, `/`, NUL, `\` and Unicode tricks are refused by construction;
//! - reads ([`checked_read`]) `lstat` every directory between the root and the object, which
//!   must be real directories (a symlinked directory would lead outside), and the object, which
//!   must be a regular file (never a symlink);
//! - writes ([`write_new`]) only go to `<inbox root>/<album id hex>/`, only create new names
//!   (`O_CREAT|O_EXCL` on a random temporary name, then a rename that fails on an existing
//!   target), never open an existing file for writing, never follow a symlink, never create a
//!   hard link, and remove their temporary file on failure.
//!
//! On Tyron storage the box enforces the same limits too: reads use a read-only sub-account whose
//! home is the `spaces` folder, writes a sub-account whose home is `spaces/inbox`
//! (`super::managed`).

use std::path::Path;

use tcore_space::{SpaceId, names};

use crate::gateway::sftp as gw;
use crate::shares::sftp_read::{self, FileKind};

/// Whether `root` is an acceptable root (the `spaces` folder for reads, its `inbox` for writes):
/// empty (the login directory, a sub-account's home) or a relative path of 1–16 components, each
/// `[A-Za-z0-9._-]{1,64}`, neither `.` nor `..`, at most 255 bytes.
#[must_use]
pub fn valid_root(root: &str) -> bool {
    sftp_read::valid_shares_dir(root)
}

fn join(root: &str, rest: &str) -> String {
    if root.is_empty() { rest.to_owned() } else { format!("{root}/{rest}") }
}

/// Directories between a read root and an object, in order (each must be a real directory),
/// and the object's path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadPath {
    /// Directories to `lstat`, outermost first (the root itself when it is not the login dir).
    pub dirs: Vec<String>,
    /// The object.
    pub file: String,
}

/// The path of album object `name` under the read root (`spaces`): `<root>/<id>/<name>` for the
/// album folder, `<root>/inbox/<id>/<segment>` for a contribution. `None` for any other name or
/// an invalid root.
#[must_use]
pub fn read_path(root: &str, space: &SpaceId, name: &str) -> Option<ReadPath> {
    if !valid_root(root) || !names::is_readable(name) {
        return None;
    }
    let id = crate::crypto::hex(space);
    let mut dirs = Vec::new();
    if !root.is_empty() {
        dirs.push(root.to_owned());
    }
    let file = if let Some(seg) = name.strip_prefix("inbox/") {
        dirs.push(join(root, "inbox"));
        dirs.push(join(root, &format!("inbox/{id}")));
        join(root, &format!("inbox/{id}/{seg}"))
    } else {
        dirs.push(join(root, &id));
        join(root, &format!("{id}/{name}"))
    };
    Some(ReadPath { dirs, file })
}

/// The album's folder under the inbox root (`spaces/inbox`) and the path of a new contribution
/// `segment` (`c-<32 hex>.s<k>`) in it. `None` for any other name or an invalid root.
#[must_use]
pub fn inbox_path(root: &str, space: &SpaceId, segment: &str) -> Option<(String, String)> {
    if !valid_root(root) || !names::is_inbox(&format!("inbox/{segment}")) {
        return None;
    }
    let dir = join(root, &crate::crypto::hex(space));
    let file = format!("{dir}/{segment}");
    Some((dir, file))
}

/// Read failures.
#[derive(Debug)]
pub enum ReadError {
    /// No such object, or a path element that is not what it must be (symlink, not a directory,
    /// not a regular file): the member sees `404` either way.
    NotFound,
    /// The box failed.
    Box(sftp_read::Error),
}

/// Checks the path of an object before it is read: every directory is a real directory and the
/// object a regular file. Returns its size.
///
/// # Errors
///
/// [`ReadError`].
pub async fn checked_read(conn: &sftp_read::Conn, path: &ReadPath) -> Result<u64, ReadError> {
    for dir in &path.dirs {
        match conn.lstat(dir).await {
            Ok(Some(m)) if m.kind == FileKind::Directory => {}
            Ok(_) => return Err(ReadError::NotFound),
            Err(e) => return Err(ReadError::Box(e)),
        }
    }
    match conn.lstat(&path.file).await {
        Ok(Some(m)) if m.kind == FileKind::Regular => Ok(m.size),
        Ok(_) => Err(ReadError::NotFound),
        Err(e) => Err(ReadError::Box(e)),
    }
}

/// Write failures.
#[derive(Debug)]
pub enum WriteError {
    /// The name exists already (members never overwrite anything).
    Exists,
    /// A path element is not a real directory (a symlink or a file where a folder must be).
    BadPath,
    /// The box failed.
    Box(gw::Error),
}

impl From<gw::Error> for WriteError {
    fn from(e: gw::Error) -> Self {
        Self::Box(e)
    }
}

/// Creates the directories `root` (when not the login directory) and `dir` if missing, refusing
/// anything that exists but is not a real directory.
async fn ensure_dirs(conn: &gw::Conn, root: &str, dir: &str) -> Result<(), WriteError> {
    let mut chain: Vec<String> = Vec::new();
    if !root.is_empty() {
        let mut current = String::new();
        for part in root.split('/') {
            if !current.is_empty() {
                current.push('/');
            }
            current.push_str(part);
            chain.push(current.clone());
        }
    }
    chain.push(dir.to_owned());
    for d in chain {
        match conn.lstat_kind(&d).await? {
            Some(gw::Kind::Directory) => {}
            Some(_) => return Err(WriteError::BadPath),
            None => match conn.mkdir(&d).await {
                Ok(()) => {}
                // Created meanwhile by a parallel write: check what it is.
                Err(e) => match conn.lstat_kind(&d).await? {
                    Some(gw::Kind::Directory) => {}
                    Some(_) => return Err(WriteError::BadPath),
                    None => return Err(e.into()),
                },
            },
        }
    }
    Ok(())
}

/// Writes the local file `local` as the new contribution `segment` of album `space` under the
/// inbox root: never over an existing name, never through a symlink.
///
/// # Errors
///
/// [`WriteError`]; nothing is left behind on failure.
pub async fn write_new(
    conn: &gw::Conn,
    root: &str,
    space: &SpaceId,
    segment: &str,
    local: &Path,
) -> Result<(), WriteError> {
    let (dir, file) = inbox_path(root, space, segment).ok_or(WriteError::BadPath)?;
    ensure_dirs(conn, root, &dir).await?;
    if conn.lstat_kind(&file).await?.is_some() {
        return Err(WriteError::Exists);
    }
    let rand = crate::crypto::hex(&crate::crypto::random_bytes::<8>());
    let part = format!("{dir}/.{segment}.{rand}.part");
    let written = conn.put_file_exclusive(&part, local).await;
    if let Err(e) = written {
        let _ = conn.remove(&part).await;
        return Err(e.into());
    }
    match conn.rename(&part, &file).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = conn.remove(&part).await;
            if matches!(conn.lstat_kind(&file).await, Ok(Some(_))) {
                Err(WriteError::Exists)
            } else {
                Err(e.into())
            }
        }
    }
}

/// Removes the contribution `segment` of album `space` under the inbox root: only a regular
/// file in a real directory (never through a symlink). Missing is fine.
///
/// # Errors
///
/// [`WriteError`].
pub async fn remove(
    conn: &gw::Conn,
    root: &str,
    space: &SpaceId,
    segment: &str,
) -> Result<(), WriteError> {
    let (dir, file) = inbox_path(root, space, segment).ok_or(WriteError::BadPath)?;
    let mut chain = Vec::new();
    if !root.is_empty() {
        chain.push(root.to_owned());
    }
    chain.push(dir);
    for d in chain {
        match conn.lstat_kind(&d).await? {
            Some(gw::Kind::Directory) => {}
            None => return Ok(()),
            Some(_) => return Err(WriteError::BadPath),
        }
    }
    match conn.lstat_kind(&file).await? {
        None => Ok(()),
        Some(gw::Kind::File) => Ok(conn.remove(&file).await?),
        Some(_) => Err(WriteError::BadPath),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const SPACE: SpaceId = [0xab; 16];
    fn id() -> String {
        crate::crypto::hex(&SPACE)
    }
    fn seg() -> String {
        names::segment(&[0x0c; 16], 3)
    }

    #[test]
    fn known_paths() {
        let r = read_path("tdrive/a/spaces", &SPACE, &seg()).unwrap();
        assert_eq!(r.file, format!("tdrive/a/spaces/{}/{}", id(), seg()));
        assert_eq!(r.dirs, vec!["tdrive/a/spaces".to_owned(), format!("tdrive/a/spaces/{}", id())]);
        let r = read_path("", &SPACE, &format!("inbox/{}", seg())).unwrap();
        assert_eq!(r.file, format!("inbox/{}/{}", id(), seg()));
        assert_eq!(r.dirs, vec!["inbox".to_owned(), format!("inbox/{}", id())]);
        assert_eq!(
            read_path("spaces", &SPACE, "head").unwrap().file,
            format!("spaces/{}/head", id())
        );
        let (d, f) = inbox_path("spaces/inbox", &SPACE, &seg()).unwrap();
        assert_eq!(d, format!("spaces/inbox/{}", id()));
        assert_eq!(f, format!("{d}/{}", seg()));
        assert!(inbox_path("", &SPACE, &seg()).is_some());
    }

    #[test]
    fn hostile_inputs_are_refused() {
        for name in [
            "../x",
            "..",
            "/etc/passwd",
            "inbox/../c-abababababababababababababababab.s0",
            "c-abababababababababababababababab.s0/../../x",
            "inbox/head",
            "inbox",
            ".ssh/authorized_keys",
            "c-abababababababababababababababab.s0\0",
            "c-abababababababababababababababab.s0\n",
            "C-ABABABABABABABABABABABABABABABAB.s0",
            "c-ab\\..\\x.s0",
            "",
        ] {
            assert!(read_path("spaces", &SPACE, name).is_none(), "{name:?}");
            assert!(inbox_path("spaces/inbox", &SPACE, name).is_none(), "{name:?}");
        }
        for root in ["/", "/spaces", "../spaces", "spaces/..", "~/spaces", "a//b", "a/./b", "a\\b"]
        {
            assert!(read_path(root, &SPACE, &seg()).is_none(), "{root:?}");
            assert!(inbox_path(root, &SPACE, &seg()).is_none(), "{root:?}");
        }
        // Only a bare segment may be written: not head, not a nested inbox name.
        assert!(inbox_path("i", &SPACE, "head").is_none());
        assert!(inbox_path("i", &SPACE, &format!("inbox/{}", seg())).is_none());
    }

    /// A path is "contained" when it is the root followed by plain components that are never
    /// `.`, `..` or empty, and nothing in it can be read as absolute or as another separator.
    fn contained(root: &str, path: &str) -> bool {
        let rest = if root.is_empty() {
            path
        } else {
            match path.strip_prefix(root).and_then(|r| r.strip_prefix('/')) {
                Some(r) => r,
                None => return false,
            }
        };
        !path.starts_with('/')
            && !path.contains('\\')
            && !path.contains('\0')
            && rest.split('/').all(|c| {
                !c.is_empty()
                    && c != "."
                    && c != ".."
                    && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]

        /// Arbitrary text as a name: either refused, or a path inside the root that names this
        /// album's folder or its inbox folder and nothing else.
        #[test]
        fn arbitrary_names_stay_inside(
            name in ".{0,80}",
            root in prop::sample::select(vec!["", "spaces", "tdrive/acct/v1/spaces"]),
            space in prop::array::uniform16(any::<u8>()),
        ) {
            let id = crate::crypto::hex(&space);
            if let Some(p) = read_path(root, &space, &name) {
                prop_assert!(contained(root, &p.file), "{:?}", p.file);
                let album = super::join(root, &format!("{id}/"));
                let inbox = super::join(root, &format!("inbox/{id}/"));
                prop_assert!(p.file.starts_with(&album) || p.file.starts_with(&inbox));
                prop_assert!(p.dirs.iter().all(|d| contained(root, d) || d == root));
            }
            if let Some((dir, file)) = inbox_path(root, &space, &name) {
                prop_assert!(contained(root, &file));
                prop_assert_eq!(dir, super::join(root, &id));
                prop_assert!(!file.contains("/../") && !name.contains('/'));
            }
        }

        /// Names built from the grammar's own alphabet plus separators and dots (a denser search
        /// around valid names than arbitrary text).
        #[test]
        fn near_valid_names_stay_inside(
            name in "(inbox/|\\.\\./|/|\\./)?c-[0-9a-f./]{30,34}\\.s[0-9./]{1,7}",
            space in prop::array::uniform16(any::<u8>()),
        ) {
            if let Some(p) = read_path("spaces", &space, &name) {
                prop_assert!(contained("spaces", &p.file), "{:?}", p.file);
            }
            if let Some((_, f)) = inbox_path("spaces/inbox", &space, &name) {
                prop_assert!(contained("spaces/inbox", &f), "{:?}", f);
            }
        }

        /// Roots from arbitrary text: accepted only when plain and relative.
        #[test]
        fn arbitrary_roots(root in ".{0,60}") {
            if valid_root(&root) && !root.is_empty() {
                prop_assert!(!root.starts_with('/') && !root.starts_with('~'));
                prop_assert!(root.split('/').all(|c| !c.is_empty() && c != "." && c != ".."
                    && c.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))));
            }
        }
    }
}
