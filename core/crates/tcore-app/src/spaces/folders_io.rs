// SPDX-License-Identifier: Apache-2.0
//! Content of shared folders: resumable, chunked uploads and resumable, hash-checked downloads
//! (`docs/format/shared-folders.md` §7).
//!
//! **Upload.** A file is encrypted under a fresh file key in segments of 8 MiB (1 MiB blocks ×
//! 8); every segment is its own object — the owner writes it to its box (`spaces/<id>/`), a
//! member through the server into the inbox. Before a segment is sent, its name, size and
//! SHA-256 go into a journal on this device (`<profile>/spaces/uploads/`, sealed: it holds the
//! file key), keyed by the space, the source path, its size and modification time. A later call
//! for the same unchanged file keeps the segments the storage holds (the owner's box, or the
//! server's listing of this member's own uploads) and goes on after them: the encryptor resumes
//! at the next segment, nothing already stored is sent again.
//!
//! **Download.** Segment by segment into `<dest>.part.seg` in ranges of 8 MiB (resumed from its
//! length); the whole segment is checked against the SHA-256 in the signed manifest **before**
//! it is decrypted, then its plaintext is appended to `<dest>.part` and the progress written to
//! `<dest>.part.json`. At the end `<dest>.part` is renamed to `dest`. A call after an
//! interruption continues after the last complete segment.
//!
//! **Cancelling**. A cancelled transfer stops between two pieces and stays resumable:
//! the journal (or `<dest>.part`) is as after an interruption. An upload is not cancelled any
//! more once its entry is being announced, so a call that reports `Cancelled` announced nothing.
//! [`Profile::shared_folder_discard_upload`] forgets an upload nobody will resume.

use std::io::{Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tcore_api::CancelToken;
use tcore_crypto::rng::random_array;
use tcore_crypto::{FileId, FileKey, ObjectId, OsRandom};
use tcore_format::content::{ContentParams, SegmentCipher, SegmentHeader, StreamEncryptor};
use tcore_space::body::{FileEntry, FileRole, SegmentEntry};
use tcore_space::state::SpaceState;
use tcore_space::{SpaceError, SpaceId, names};
use tcore_store::{BlobPath, Lane, PutManyOptions};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

use super::folders::FolderProgress;
use super::owner::album_params;
use super::{hex, unhex16};
use crate::error::{AppError, AppResult};
use crate::profile::Profile;
use crate::source::SourceRule;

/// Range of one read.
const CHUNK: u64 = 8 << 20;
const JOURNAL_AAD: &[u8] = b"tdrive/v1/space/upload-journal";

fn internal(e: impl std::fmt::Display) -> AppError {
    AppError::Internal(e.to_string())
}

fn integrity(e: impl std::fmt::Display) -> AppError {
    AppError::Integrity(e.to_string())
}

/// Lower-case hex of any length (`super::hex` is for 16-byte ids only).
fn hex_any(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unhex_vec(s: &str) -> Option<Vec<u8>> {
    super::joins::unhex(s)
}

#[derive(Serialize, Deserialize, Clone)]
struct JSeg {
    name: String,
    sha256: String,
    size: u64,
    /// SHA-256 of the plaintext (checked uploads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    plain: Option<String>,
}

/// How an upload reads its source and what it reports.
#[derive(Debug, Clone, Copy, Default)]
pub struct FolderSource {
    /// How the source is opened.
    pub rule: SourceRule,
    /// Report the SHA-256 of what was read, and keep the journal of the finished upload until
    /// [`Profile::shared_folder_finish_upload`]: a caller that ended before it could store the
    /// result gets the same one again instead of a second file.
    pub checked: bool,
}

/// What a checked write did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedFolderWrite {
    /// The write.
    pub write: super::SharedFolderWrite,
    /// SHA-256 of the content the core read from the source and stored.
    pub sha256: Option<[u8; 32]>,
}

/// SHA-256 of a source read in order: the whole and each plaintext segment.
struct PlainHash {
    whole: tcore_crypto::hash::Sha256Hasher,
    segment: tcore_crypto::hash::Sha256Hasher,
    in_segment: u64,
    segment_size: u64,
    /// Complete segments.
    done: Vec<String>,
}

impl PlainHash {
    fn new(segment_size: u64) -> Self {
        Self {
            whole: tcore_crypto::hash::Sha256Hasher::new(),
            segment: tcore_crypto::hash::Sha256Hasher::new(),
            in_segment: 0,
            segment_size,
            done: Vec::new(),
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.whole.update(data);
        while !data.is_empty() {
            let room = usize::try_from(self.segment_size - self.in_segment).unwrap_or(usize::MAX);
            let (now, rest) = data.split_at(room.min(data.len()));
            self.segment.update(now);
            self.in_segment += now.len() as u64;
            if self.in_segment == self.segment_size {
                self.close();
            }
            data = rest;
        }
    }

    fn close(&mut self) {
        let h = std::mem::take(&mut self.segment);
        self.done.push(hex_any(&h.finalize()));
        self.in_segment = 0;
    }

    /// The end of the file: `count` segments (an empty file has one).
    fn end(&mut self, count: usize) {
        if self.done.len() < count {
            self.close();
        }
    }
}

/// The upload journal of one source file.
#[derive(Serialize, Deserialize)]
struct Journal {
    space: String,
    file_id: String,
    key: String,
    size: u64,
    mtime_ms: i64,
    block_size: u32,
    segment_blocks: u32,
    segments: Vec<JSeg>,
}

/// A file whose segments are all stored; announced by an entry the caller builds.
pub(crate) struct Uploaded {
    pub file_id: [u8; 16],
    key: FileKey,
    size: u64,
    params: ContentParams,
    segments: Vec<SegmentEntry>,
    pub modified_ms: i64,
    /// Segments sent by this call (the others were stored before).
    pub sent: usize,
    /// SHA-256 of the source (checked uploads).
    pub sha256: Option<[u8; 32]>,
    checked: bool,
    journal: PathBuf,
}

impl Uploaded {
    /// The file entry for `item`, its key wrapped under the space's current key version.
    pub(crate) fn entry(&self, s: &SpaceState, item: &[u8; 16]) -> Result<FileEntry, SpaceError> {
        let (kv, key) = s.wrap_file_key(item, &self.file_id, &self.key, &mut OsRandom)?;
        Ok(FileEntry {
            role: FileRole::Original,
            file_id: self.file_id,
            size: self.size,
            mime: None,
            block_size: self.params.block_size(),
            segment_blocks: self.params.segment_blocks(),
            segments: self.segments.clone(),
            kv,
            key,
        })
    }

    /// The entry is in the log: the journal is no longer needed.
    pub(crate) fn finished(&self, _profile: &Profile) {
        if !self.checked {
            let _ = std::fs::remove_file(&self.journal);
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct DownloadState {
    file_id: String,
    size: u64,
    /// Complete segments in `.part`.
    done: u32,
}

fn mtime_ms(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

impl FolderSource {
    /// The descriptor everything is read from, when the rule asks for one.
    fn open(self, src: &str) -> AppResult<Option<std::fs::File>> {
        match self.rule {
            SourceRule::Any => Ok(None),
            SourceRule::NoSymlinks => crate::source::open_no_symlinks(Path::new(src)).map(Some),
        }
    }

    /// A reader of the source (its position is shared with `held`: seek first).
    fn reader(self, src: &str, held: Option<&std::fs::File>) -> AppResult<tokio::fs::File> {
        let file = match held {
            Some(f) => f.try_clone()?,
            None => std::fs::File::open(src)?,
        };
        Ok(tokio::fs::File::from_std(file))
    }
}

impl Profile {
    pub(super) fn journal_key(&self) -> AppResult<tcore_crypto::AeadKey> {
        let mk = self.inner.master_key()?;
        let oid = tcore_crypto::hash::sha256(&[JOURNAL_AAD]);
        let mut id = [0u8; 16];
        id.copy_from_slice(&oid[..16]);
        let k = mk.metadata_key().blob_key(&ObjectId(id));
        Ok(tcore_crypto::AeadKey::from_bytes(*k.expose_secret()))
    }

    /// A checked upload has its own journal: it never resumes, replaces or cleans away what the
    /// person's own upload of the same file stored.
    fn journal_path(
        &self,
        space: &SpaceId,
        src: &str,
        size: u64,
        mtime: i64,
        checked: bool,
    ) -> AppResult<PathBuf> {
        let dir = self.directory().join("spaces").join("uploads");
        std::fs::create_dir_all(&dir)?;
        let h = tcore_crypto::hash::sha256(&[
            JOURNAL_AAD,
            space,
            src.as_bytes(),
            &size.to_be_bytes(),
            &mtime.to_be_bytes(),
            if checked { b"checked" } else { b"" },
        ]);
        Ok(dir.join(format!("{}.j", hex(&h[..16]))))
    }

    fn load_journal(&self, path: &Path) -> Option<Journal> {
        let raw = std::fs::read(path).ok()?;
        let nonce: [u8; 24] = raw.get(..24)?.try_into().ok()?;
        let plain = self.journal_key().ok()?.open(&nonce, JOURNAL_AAD, &raw[24..]).ok()?;
        serde_json::from_slice(&plain).ok()
    }

    fn save_journal(&self, path: &Path, j: &Journal) -> AppResult<()> {
        let plain = zeroize::Zeroizing::new(serde_json::to_vec(j).map_err(internal)?);
        let nonce: [u8; 24] = random_array(&mut OsRandom).map_err(internal)?;
        let ct = self.journal_key()?.seal(&nonce, JOURNAL_AAD, &plain).map_err(internal)?;
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, [nonce.to_vec(), ct].concat())?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Names (without `inbox/`) and sizes of this member's own uploads in a space's inbox.
    async fn own_inbox(
        &self,
        space: &SpaceId,
        cancel: &CancelToken,
    ) -> AppResult<std::collections::BTreeMap<String, u64>> {
        let mut out = std::collections::BTreeMap::new();
        let mut after: Option<String> = None;
        for _ in 0..10_000 {
            let page = self.inner.api.space_own_inbox(space, after.as_deref(), cancel).await?;
            let Some(last) = page.last().map(|o| o.name.clone()) else { break };
            for o in page {
                if let Some(n) = o.name.strip_prefix("inbox/") {
                    out.insert(n.to_owned(), o.size);
                }
            }
            let next = last.strip_prefix("inbox/").unwrap_or(&last).to_owned();
            if after.as_deref() == Some(next.as_str()) {
                break;
            }
            after = Some(next);
        }
        Ok(out)
    }

    /// Encrypts and stores a file's segments, resuming an earlier interrupted call for the same
    /// unchanged file. `stop_after`: tests stop after that many new segments.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn folder_upload_content(
        &self,
        space: &SpaceId,
        state: &SpaceState,
        src: &str,
        how: FolderSource,
        progress: Option<FolderProgress>,
        stop_after: Option<usize>,
        cancel: &CancelToken,
    ) -> AppResult<Uploaded> {
        let held = how.open(src)?;
        let stat = || held.as_ref().map_or_else(|| std::fs::metadata(src), std::fs::File::metadata);
        let meta = stat()?;
        if !meta.is_file() {
            return Err(AppError::InvalidInput("not a file".into()));
        }
        let size = meta.len();
        let mtime = mtime_ms(&meta);
        let jpath = self.journal_path(space, src, size, mtime, how.checked)?;
        let params = album_params();
        let fresh = || -> AppResult<Journal> {
            let fid: [u8; 16] = random_array(&mut OsRandom).map_err(internal)?;
            let key = FileKey::generate(&mut OsRandom).map_err(internal)?;
            Ok(Journal {
                space: hex(space),
                file_id: hex(&fid),
                key: hex_any(key.expose_secret()),
                size,
                mtime_ms: mtime,
                block_size: params.block_size(),
                segment_blocks: params.segment_blocks(),
                segments: vec![],
            })
        };
        let mut j = match self.load_journal(&jpath) {
            // A journal whose file the log already names belongs to another item: its segments
            // are never reused (nor dropped with this upload).
            Some(j)
                if unhex16(&j.file_id)
                    .is_ok_and(|fid| Self::item_of_file(state, &fid).is_none())
                    && j.space == hex(space)
                    && j.size == size
                    && j.mtime_ms == mtime
                    && j.block_size == params.block_size()
                    && j.segment_blocks == params.segment_blocks() =>
            {
                j
            }
            _ => fresh()?,
        };
        let owner = state.is_owner();
        let r = if owner { Some(self.inner.running()?) } else { None };
        let folder = names::folder(space);
        // Keep the journal's segments the storage really holds, in order.
        let mut kept = 0;
        if !j.segments.is_empty() {
            if let Some(r) = &r {
                for s in &j.segments {
                    let p = BlobPath::new(format!("{folder}/{}", s.name)).map_err(internal)?;
                    match r.store.stat(Lane::Bulk, &p).await {
                        Ok(st) if st.size == s.size => kept += 1,
                        _ => break,
                    }
                }
            } else {
                let listed = self.own_inbox(space, cancel).await?;
                for s in &j.segments {
                    if listed.get(&s.name) == Some(&s.size) {
                        kept += 1;
                    } else {
                        break;
                    }
                }
            }
        }
        j.segments.truncate(kept);
        // The stored segments must hold what the source holds now, by content: the size and the
        // time of a file can be the same after an edit.
        let mut plain = how.checked.then(|| PlainHash::new(params.segment_size()));
        if let Some(h) = &mut plain
            && kept > 0
        {
            let end = (kept as u64 * params.segment_size()).min(size);
            let read = Self::hash_source(how.reader(src, held.as_ref())?, end, h, cancel).await?;
            if end == size {
                h.end(kept);
            }
            let same = read == end
                && h.done.len() == kept
                && j.segments.iter().zip(&h.done).all(|(s, d)| s.plain.as_ref() == Some(d));
            if !same {
                // Without hashes they are not from a checked upload: somebody else's, left alone.
                if j.segments.iter().all(|s| s.plain.is_some()) {
                    self.folder_drop_segments(space, owner, &j).await.ok();
                }
                j = fresh()?;
                kept = 0;
                plain = Some(PlainHash::new(params.segment_size()));
            }
        }
        let fid = unhex16(&j.file_id)?;
        let key_bytes: [u8; 32] = unhex_vec(&j.key)
            .and_then(|k| k.try_into().ok())
            .ok_or_else(|| internal("journal key"))?;
        let key = FileKey::from_bytes(key_bytes);
        let resumed_after = kept;
        self.save_journal(&jpath, &j)?;
        let layout = params.layout(size).map_err(internal)?;
        let count = layout.segment_count() as usize;
        let report = |done: u64| {
            if let Some(p) = &progress {
                p(done.min(size), size);
            }
        };
        let mut sent = 0;
        if j.segments.len() < count {
            let resume_at = u32::try_from(j.segments.len()).map_err(internal)?;
            let offset = u64::from(resume_at) * params.segment_size();
            report(offset);
            let mut file = how.reader(src, held.as_ref())?;
            file.seek(std::io::SeekFrom::Start(offset)).await?;
            let mut enc = if resume_at == 0 {
                StreamEncryptor::new(key.clone(), FileId(fid), params)
            } else {
                // Only the segment index of this header is used: the next block starts a new
                // segment (with its own fresh salt).
                let h =
                    SegmentHeader::new(params, resume_at - 1, &mut OsRandom).map_err(internal)?;
                StreamEncryptor::resume(key.clone(), FileId(fid), &h, params.segment_blocks())
                    .map_err(internal)?
            };
            let objects = if owner { None } else { Some(self.inner.api.space_objects()?) };
            if let Some(r) = &r {
                r.store
                    .create_dir_all(Lane::Bulk, &BlobPath::new(folder.clone()).map_err(internal)?)
                    .await?;
            }
            let mut buf = vec![0u8; 1 << 20];
            let mut read = offset;
            let mut current: Vec<u8> = Vec::new();
            loop {
                cancel.check()?;
                let n = file.read(&mut buf).await?;
                read += n as u64;
                if let Some(h) = &mut plain {
                    if n == 0 { h.end(count) } else { h.update(&buf[..n]) }
                }
                let chunks = if n == 0 {
                    std::mem::replace(
                        &mut enc,
                        StreamEncryptor::new(key.clone(), FileId(fid), params),
                    )
                    .finish(&mut OsRandom)
                } else {
                    enc.update(&buf[..n], &mut OsRandom)
                }
                .map_err(internal)?;
                for c in chunks {
                    current.extend_from_slice(&c.bytes);
                    if !c.segment_complete {
                        continue;
                    }
                    let seg = std::mem::take(&mut current);
                    let sha = tcore_crypto::hash::sha256(&[&seg]);
                    let name = names::segment(&fid, c.segment);
                    let len = seg.len() as u64;
                    // The intent first: a segment stored just before an interruption is then
                    // recognised by its name and size.
                    j.segments.push(JSeg {
                        name: name.clone(),
                        sha256: hex_any(&sha),
                        size: len,
                        plain: plain.as_ref().and_then(|h| h.done.get(c.segment as usize).cloned()),
                    });
                    self.save_journal(&jpath, &j)?;
                    if let Some(r) = &r {
                        let p = BlobPath::new(format!("{folder}/{name}")).map_err(internal)?;
                        let put = r
                            .store
                            .put_many(
                                Lane::Bulk,
                                vec![(p, Bytes::from(seg))],
                                PutManyOptions::default(),
                            )
                            .await;
                        put.into_iter().next().unwrap_or(Ok(()))?;
                    } else if let Some(o) = &objects {
                        match o.write_inbox(space, &name, seg, cancel).await {
                            Ok(()) => {}
                            Err(e) if tcore_api::spaces::is_contribution_limit(&e) => {
                                return Err(AppError::StorageFull);
                            }
                            Err(tcore_api::ApiError::UnknownServerError {
                                status: 409, ..
                            }) => {
                                // Stored by an attempt this journal does not know: start again
                                // with a new file id next time.
                                let _ = std::fs::remove_file(&jpath);
                                return Err(AppError::Rejected(
                                    "the upload has to start again; try again".into(),
                                ));
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                    sent += 1;
                    report(u64::from(c.segment + 1) * params.segment_size());
                    if stop_after == Some(sent) {
                        return Err(AppError::Cancelled);
                    }
                }
                if n == 0 {
                    break;
                }
            }
            if read != size || !current.is_empty() {
                self.folder_drop_segments(space, owner, &j).await.ok();
                let _ = std::fs::remove_file(&jpath);
                return Err(AppError::LocalFile("the file changed while it was uploaded".into()));
            }
        }
        // Edited in place while it was read (same size): the stored segments may mix two states of
        // the file, which must not be announced.
        let now = stat()?;
        if now.len() != size || mtime_ms(&now) != mtime {
            self.folder_drop_segments(space, owner, &j).await.ok();
            let _ = std::fs::remove_file(&jpath);
            return Err(AppError::LocalFile("the file changed while it was uploaded".into()));
        }
        cancel.check()?;
        // A resumed member upload continued after segments that may be days old; the owner's
        // device releases uploads nobody announced. Before announcing, the segments kept from
        // the earlier call must still be there, or the file would be announced with parts that
        // are gone.
        if !owner && resumed_after > 0 {
            let listed = self.own_inbox(space, cancel).await?;
            if j.segments.iter().take(resumed_after).any(|s| listed.get(&s.name) != Some(&s.size)) {
                let _ = std::fs::remove_file(&jpath);
                return Err(AppError::Rejected("the upload has to start again; try again".into()));
            }
        }
        report(size);
        let segments = j
            .segments
            .iter()
            .map(|s| {
                let sha: [u8; 32] = unhex_vec(&s.sha256)
                    .and_then(|b| b.try_into().ok())
                    .ok_or_else(|| internal("journal hash"))?;
                let name = if owner { s.name.clone() } else { format!("inbox/{}", s.name) };
                Ok(SegmentEntry { name, sha256: sha, size: s.size })
            })
            .collect::<AppResult<Vec<_>>>()?;
        Ok(Uploaded {
            file_id: fid,
            key,
            size,
            params,
            segments,
            modified_ms: mtime,
            sent,
            sha256: plain.map(|h| h.whole.finalize()),
            checked: how.checked,
            journal: jpath,
        })
    }

    /// The item an earlier call for the same unchanged file already announced, when the app ended
    /// between the announcement and the end of that call (or before a checked result was stored):
    /// its journal is still here and names a file the folder's log holds. Uploading again would
    /// add the file a second time. With the item, the file id and, for a checked upload, the
    /// digest of the source, which must still be the announced content.
    pub(super) async fn folder_announced(
        &self,
        space: &SpaceId,
        state: &SpaceState,
        src: &str,
        how: FolderSource,
        accept: impl Fn(&[u8; 16]) -> bool,
        cancel: &CancelToken,
    ) -> AppResult<Option<([u8; 16], [u8; 16], Option<[u8; 32]>)>> {
        let held = how.open(src)?;
        let meta = match &held {
            Some(f) => f.metadata()?,
            None => std::fs::metadata(src)?,
        };
        let path = self.journal_path(space, src, meta.len(), mtime_ms(&meta), how.checked)?;
        let Some(j) = self.load_journal(&path) else { return Ok(None) };
        let fid = unhex16(&j.file_id)?;
        let Some(item) = Self::item_of_file(state, &fid).filter(|i| accept(i)) else {
            return Ok(None);
        };
        if !how.checked {
            let _ = std::fs::remove_file(&path);
            return Ok(Some((item, fid, None)));
        }
        if j.segments.iter().any(|s| s.plain.is_none()) {
            // Announced by an unchecked call: what it read is not known.
            return Ok(Some((item, fid, None)));
        }
        let params = ContentParams::new(j.block_size, j.segment_blocks).map_err(internal)?;
        let mut h = PlainHash::new(params.segment_size());
        Self::hash_source(how.reader(src, held.as_ref())?, j.size, &mut h, cancel).await?;
        h.end(j.segments.len());
        if !j.segments.iter().map(|s| s.plain.as_ref()).eq(h.done.iter().map(Some)) {
            return Err(AppError::LocalFile("the file changed after it was uploaded".into()));
        }
        Ok(Some((item, fid, Some(h.whole.finalize()))))
    }

    fn item_of_file(state: &SpaceState, fid: &[u8; 16]) -> Option<[u8; 16]> {
        state
            .items()
            .iter()
            .find(|(_, it)| it.manifest.files.iter().chain(&it.history).any(|f| f.file_id == *fid))
            .map(|(id, _)| *id)
    }

    /// Hashes the first `end` bytes of a source; returns how many there were.
    async fn hash_source(
        mut file: tokio::fs::File,
        end: u64,
        h: &mut PlainHash,
        cancel: &CancelToken,
    ) -> AppResult<u64> {
        file.seek(std::io::SeekFrom::Start(0)).await?;
        let mut file = file.take(end);
        let mut buf = vec![0u8; 1 << 20];
        let mut read = 0;
        loop {
            cancel.check()?;
            let n = file.read(&mut buf).await?;
            if n == 0 {
                return Ok(read);
            }
            h.update(&buf[..n]);
            read += n as u64;
        }
    }

    /// Deletes an abandoned upload's segments from the owner's box (a member cannot delete from
    /// the inbox; the owner's device releases what nobody announced). Asks the log first, as it is
    /// now: another call may have announced the file meanwhile, and its content would be gone.
    async fn folder_drop_segments(
        &self,
        space: &SpaceId,
        owner: bool,
        j: &Journal,
    ) -> AppResult<Option<[u8; 16]>> {
        let me = self.space_me()?;
        let (_, state, _) = self.folder_pull(space, &me, &CancelToken::new()).await?;
        if let Some(item) = Self::item_of_file(&state, &unhex16(&j.file_id)?) {
            return Ok(Some(item));
        }
        if !owner {
            return Ok(None);
        }
        let r = self.inner.running()?;
        let folder = names::folder(space);
        for s in &j.segments {
            let p = BlobPath::new(format!("{folder}/{}", s.name)).map_err(internal)?;
            match r.store.delete(Lane::Bulk, &p).await {
                Ok(()) | Err(tcore_store::StoreError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(None)
    }

    /// Forgets the interrupted or cancelled upload of `src` (its size and modification time as
    /// they were: the file itself may be gone) and frees what it stored. The owner's segments are
    /// deleted from its box; a member's are released by the owner's device like every upload
    /// nobody announced. When the file was added after all, nothing changes and its item is
    /// returned. Do not call it while the upload runs.
    ///
    /// # Errors
    ///
    /// Network and storage errors; the upload is then still known and the call can be repeated.
    pub async fn shared_folder_discard_upload(
        &self,
        id: &str,
        src: &str,
        size: u64,
        modified_ms: i64,
    ) -> AppResult<Option<String>> {
        let space = unhex16(id)?;
        let path = self.journal_path(&space, src, size, modified_ms, true)?;
        let Some(j) = self.load_journal(&path) else { return Ok(None) };
        let me = self.space_me()?;
        let owner = {
            let store = self.space_store()?;
            self.space_state(&store, &space, &me).is_ok_and(|(s, _)| s.is_owner())
        };
        match self.folder_drop_segments(&space, owner, &j).await {
            Ok(Some(item)) => return Ok(Some(hex(&item))),
            // The folder is gone, and its objects with it.
            Ok(None) | Err(AppError::NotFound) => {}
            Err(e) => return Err(e),
        }
        let _ = std::fs::remove_file(&path);
        Ok(None)
    }

    /// The result of a checked upload is stored: its journal is no longer needed. Local only.
    ///
    /// # Errors
    ///
    /// [`AppError::InvalidInput`], [`AppError::NotSignedIn`].
    pub fn shared_folder_finish_upload(
        &self,
        id: &str,
        src: &str,
        size: u64,
        modified_ms: i64,
    ) -> AppResult<()> {
        let path = self.journal_path(&unhex16(id)?, src, size, modified_ms, true)?;
        let _ = std::fs::remove_file(path);
        Ok(())
    }

    /// Downloads a file (`version`: a file id from [`Self::shared_folder_versions`], default
    /// the current one) to `dest`: resumable, every segment checked against the signed
    /// manifest before its plaintext is kept, `dest` appears only complete (atomic rename).
    /// Returns its size.
    ///
    /// # Errors
    ///
    /// [`AppError::Integrity`] for bytes that do not match, [`AppError::NotFound`] (also after
    /// removal from the folder), local file and network errors.
    pub async fn shared_folder_download(
        &self,
        id: &str,
        item: &str,
        version: Option<&str>,
        dest: &str,
        progress: Option<FolderProgress>,
    ) -> AppResult<u64> {
        let cancel = CancelToken::new();
        self.folder_download_with(id, item, version, dest, progress, None, &cancel).await
    }

    /// [`Self::shared_folder_download`] that stops when `cancel` fires, resumable like after an
    /// interruption (`<dest>.part*` stay; delete them to give up).
    ///
    /// # Errors
    ///
    /// As [`Self::shared_folder_download`]; [`AppError::Cancelled`].
    pub async fn shared_folder_download_cancellable(
        &self,
        id: &str,
        item: &str,
        version: Option<&str>,
        dest: &str,
        progress: Option<FolderProgress>,
        cancel: &CancelToken,
    ) -> AppResult<u64> {
        self.folder_download_with(id, item, version, dest, progress, None, cancel).await
    }

    /// Tests: [`Self::shared_folder_download`] that stops after `stop_after` segments of this
    /// call (an interruption).
    ///
    /// # Errors
    ///
    /// As [`Self::shared_folder_download`]; [`AppError::Cancelled`] at the interruption.
    #[cfg(feature = "test-util")]
    pub async fn shared_folder_download_for_tests(
        &self,
        id: &str,
        item: &str,
        dest: &str,
        stop_after: Option<usize>,
    ) -> AppResult<u64> {
        let cancel = CancelToken::new();
        self.folder_download_with(id, item, None, dest, None, stop_after, &cancel).await
    }

    /// Tests: the owner overwrites the first segment of an item's current version on its box
    /// with other bytes of the same size.
    ///
    /// # Errors
    ///
    /// Storage errors.
    #[cfg(feature = "test-util")]
    pub async fn corrupt_shared_folder_item_for_tests(
        &self,
        id: &str,
        item: &str,
    ) -> AppResult<()> {
        let space = unhex16(id)?;
        let item = unhex16(item)?;
        let me = self.space_me()?;
        let store = self.space_store()?;
        let (state, _) = self.space_state(&store, &space, &me)?;
        let it = state.items().get(&item).ok_or(AppError::NotFound)?;
        let seg = it.manifest.files[0].segments[0].clone();
        let p = names::physical(&space, &seg.name).ok_or(AppError::NotFound)?;
        let r = self.inner.running()?;
        let bytes = vec![0x5a; usize::try_from(seg.size).map_err(internal)?];
        let put = r
            .store
            .put_many(
                Lane::Bulk,
                vec![(BlobPath::new(p).map_err(internal)?, Bytes::from(bytes))],
                PutManyOptions::default(),
            )
            .await;
        put.into_iter().next().unwrap_or(Ok(()))?;
        Ok(())
    }

    #[allow(clippy::too_many_lines, clippy::too_many_arguments)]
    async fn folder_download_with(
        &self,
        id: &str,
        item: &str,
        version: Option<&str>,
        dest: &str,
        progress: Option<FolderProgress>,
        stop_after: Option<usize>,
        cancel: &CancelToken,
    ) -> AppResult<u64> {
        let space = unhex16(id)?;
        let item = unhex16(item)?;
        let me = self.space_me()?;
        // The owner may read with our server unreachable.
        let state = self.folder_read_state(&space, &me, cancel).await?;
        let it = state.items().get(&item).ok_or(AppError::NotFound)?;
        let file = it
            .manifest
            .files
            .iter()
            .chain(&it.history)
            .filter(|f| f.role == FileRole::Original)
            .find(|f| version.is_none_or(|v| hex(&f.file_id) == v))
            .cloned()
            .ok_or(AppError::NotFound)?;
        let key = state.file_key(&item, &file).map_err(super::space_error)?;
        let params = ContentParams::new(file.block_size, file.segment_blocks).map_err(integrity)?;
        let layout = params.layout(file.size).map_err(integrity)?;
        let count = layout.segment_count();
        if count as usize != file.segments.len() {
            return Err(AppError::Integrity("the manifest's segments do not fit its size".into()));
        }
        let part = PathBuf::from(format!("{dest}.part"));
        let side = PathBuf::from(format!("{dest}.part.json"));
        let segp = PathBuf::from(format!("{dest}.part.seg"));
        let plain_before =
            |k: u32| -> u64 { (0..k).filter_map(|i| layout.segment_plaintext_len(i)).sum() };
        // Resume after the complete segments of an earlier call for this very version.
        let mut st: DownloadState = std::fs::read(&side)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .filter(|s: &DownloadState| {
                s.file_id == hex(&file.file_id) && s.size == file.size && s.done <= count
            })
            .unwrap_or_default();
        let part_len = std::fs::metadata(&part).map_or(0, |m| m.len());
        if st.file_id.is_empty() || part_len < plain_before(st.done) {
            st = DownloadState { file_id: hex(&file.file_id), size: file.size, done: 0 };
            let _ = std::fs::remove_file(&segp);
        }
        let mut out =
            std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(&part)?;
        out.set_len(plain_before(st.done))?;
        out.seek(std::io::SeekFrom::End(0))?;
        std::fs::write(&side, serde_json::to_vec(&st).map_err(internal)?)?;
        // The owner's device reads straight from the owner's box (no request to our server, which
        // then never sees the owner's reads); a member, or the owner when its box does not answer,
        // through the server. Every segment is checked against the signed hash either way.
        let own_box = if state.is_owner() {
            self.inner.running().ok().map(|r| r.store.clone())
        } else {
            None
        };
        let mut objects = None;
        let report = |done: u64| {
            if let Some(p) = &progress {
                p(done.min(file.size), file.size);
            }
        };
        let mut this_call = 0;
        for k in st.done..count {
            let seg = &file.segments[k as usize];
            // Ciphertext of this segment, resumed from what an interrupted call stored.
            let mut have = std::fs::metadata(&segp).map_or(0, |m| m.len());
            if have > seg.size {
                have = 0;
            }
            let mut sf =
                std::fs::OpenOptions::new().create(true).write(true).truncate(false).open(&segp)?;
            sf.set_len(have)?;
            sf.seek(std::io::SeekFrom::End(0))?;
            while have < seg.size {
                cancel.check()?;
                let len = (seg.size - have).min(CHUNK);
                let direct = match (&own_box, names::physical(&space, &seg.name)) {
                    (Some(b), Some(p)) => match BlobPath::new(p) {
                        Ok(path) => b
                            .read_range(Lane::Bulk, &path, tcore_store::ByteRange::new(have, len))
                            .await
                            .ok(),
                        Err(_) => None,
                    },
                    _ => None,
                };
                let bytes = if let Some(b) = direct {
                    b.to_vec()
                } else {
                    if objects.is_none() {
                        objects = Some(self.inner.api.space_objects()?);
                    }
                    let Some(o) = objects.as_ref() else { return Err(AppError::Offline) };
                    o.read(&space, &seg.name, Some((have, len)), cancel).await?
                };
                if bytes.len() as u64 != len {
                    return Err(AppError::Integrity("short object".into()));
                }
                sf.write_all(&bytes)?;
                have += len;
                report(plain_before(k) + have.min(layout.segment_plaintext_len(k).unwrap_or(0)));
            }
            sf.sync_all()?;
            drop(sf);
            // The whole segment against the signed hash, before any plaintext is kept.
            let mut h = tcore_crypto::hash::Sha256Hasher::new();
            let mut f = std::fs::File::open(&segp)?;
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
            }
            if h.finalize() != seg.sha256 {
                let _ = std::fs::remove_file(&segp);
                return Err(AppError::Integrity(
                    "a shared folder object does not match its signed hash".into(),
                ));
            }
            f.seek(std::io::SeekFrom::Start(0))?;
            let mut header = [0u8; tcore_format::content::HEADER_LEN];
            f.read_exact(&mut header)?;
            let header = SegmentHeader::decode(&header).map_err(integrity)?;
            if header.params() != params {
                return Err(AppError::Integrity("segment parameters".into()));
            }
            let cipher = SegmentCipher::for_segment(&key, &FileId(file.file_id), &header, k)
                .map_err(integrity)?;
            let blocks = layout.segment_block_count(k).ok_or_else(|| integrity("layout"))?;
            for b in 0..blocks {
                let plain_len =
                    layout.block_plaintext_len(k, b).ok_or_else(|| integrity("layout"))?;
                let mut ct = vec![0u8; plain_len as usize + tcore_format::content::TAG_LEN];
                f.read_exact(&mut ct)?;
                let plain = zeroize::Zeroizing::new(
                    cipher.open_block_in_layout(&layout, b, &ct).map_err(integrity)?,
                );
                out.write_all(&plain)?;
            }
            out.sync_all()?;
            st.done = k + 1;
            std::fs::write(&side, serde_json::to_vec(&st).map_err(internal)?)?;
            let _ = std::fs::remove_file(&segp);
            report(plain_before(k + 1));
            this_call += 1;
            if stop_after == Some(this_call) && k + 1 < count {
                return Err(AppError::Cancelled);
            }
        }
        drop(out);
        if std::fs::metadata(&part)?.len() != file.size {
            return Err(AppError::Integrity("the file has the wrong size".into()));
        }
        std::fs::rename(&part, dest)?;
        let _ = std::fs::remove_file(&side);
        report(file.size);
        Ok(file.size)
    }
}
