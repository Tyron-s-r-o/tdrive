// SPDX-License-Identifier: Apache-2.0
//! Object names in an album folder on the owner's box (`shared-albums.md` §7).
//!
//! ```text
//! spaces/<space id, 32 hex>/c-<file id, 32 hex>.s<k>         hard links of library segments,
//!                                                           re-encrypted thumbnails / small files
//! spaces/<space id>/head                                    the owner's latest signed head
//! spaces/inbox/<space id>/c-<file id>.s<k>                  member contributions (server writes)
//! ```
//!
//! Manifests name contributions `inbox/c-<file id>.s<k>` (relative to the album); on the box they
//! live in `spaces/inbox/<space id>/` ([`physical`]), outside every album folder, so the server's
//! write access can be limited to `spaces/inbox/` — a folder without hard links of library files.
//!
//! `k` is the segment index in decimal without leading zeros (at most 6 digits). The server
//! serves and writes only names of this grammar; drive readers, GC and verification ignore the
//! `spaces/` folder (as they ignore `shares/`).

use crate::SpaceId;
use crate::text::hex;

/// The folder of an album, relative to the storage root.
#[must_use]
pub fn folder(space: &SpaceId) -> String {
    format!("spaces/{}", hex(space))
}

/// The folder of an album's contributions, relative to the storage root.
#[must_use]
pub fn inbox_folder(space: &SpaceId) -> String {
    format!("spaces/inbox/{}", hex(space))
}

/// Where an album object name ([`is_readable`]) is stored, relative to the storage root; `None`
/// for any other name.
#[must_use]
pub fn physical(space: &SpaceId, name: &str) -> Option<String> {
    if let Some(seg) = name.strip_prefix("inbox/") {
        is_segment(seg).then(|| format!("{}/{seg}", inbox_folder(space)))
    } else {
        is_readable(name).then(|| format!("{}/{name}", folder(space)))
    }
}

/// Name of segment `k` of a content object in the album folder.
#[must_use]
pub fn segment(file_id: &[u8; 16], k: u32) -> String {
    format!("c-{}.s{k}", hex(file_id))
}

/// Name of segment `k` of a contributed object (inbox).
#[must_use]
pub fn inbox_segment(file_id: &[u8; 16], k: u32) -> String {
    format!("inbox/{}", segment(file_id, k))
}

/// The signed head object.
pub const HEAD: &str = "head";

fn is_segment(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("c-") else { return false };
    let Some((id, k)) = rest.split_once(".s") else { return false };
    id.len() == 32
        && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        && !k.is_empty()
        && k.len() <= 6
        && k.bytes().all(|c| c.is_ascii_digit())
        && (k == "0" || !k.starts_with('0'))
}

/// Whether the server may serve this name to members.
#[must_use]
pub fn is_readable(name: &str) -> bool {
    name == HEAD || is_segment(name) || name.strip_prefix("inbox/").is_some_and(is_segment)
}

/// Whether a member may upload to this name (inbox only, never the hard-linked folder).
#[must_use]
pub fn is_inbox(name: &str) -> bool {
    name.strip_prefix("inbox/").is_some_and(is_segment)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grammar() {
        let id = [0xab; 16];
        assert!(is_readable(&segment(&id, 0)));
        assert!(is_readable(&segment(&id, 12)));
        assert!(is_inbox(&inbox_segment(&id, 3)));
        assert!(!is_inbox(&segment(&id, 3)));
        assert!(is_readable(HEAD));
        let space = [0x11; 16];
        assert_eq!(
            physical(&space, &inbox_segment(&id, 3)).unwrap(),
            format!("spaces/inbox/{}/{}", hex(&space), segment(&id, 3))
        );
        assert_eq!(
            physical(&space, &segment(&id, 0)).unwrap(),
            format!("spaces/{}/{}", hex(&space), segment(&id, 0))
        );
        assert!(physical(&space, "inbox/../x").is_none());
        for bad in [
            "../x",
            "c-ab.s0",
            "inbox/head",
            "c-ABABABABABABABABABABABABABABABAB.s0",
            "c-abababababababababababababababab.s01",
            "c-abababababababababababababababab.s",
            "inbox/../c-abababababababababababababababab.s0",
            "/c-abababababababababababababababab.s0",
        ] {
            assert!(!is_readable(bad), "{bad}");
            assert!(!is_inbox(bad), "{bad}");
        }
    }
}
