// SPDX-License-Identifier: Apache-2.0
//! One rule for "is this the same photo?" across every way photos arrive: Google Takeout,
//! the phone's backup (foreground import and Automatic adoption), Android's backup and files
//! dropped on the Mac.
//!
//! - Same content: the original's SHA-256 is already in the library.
//! - Same moment and shape ([`dedup`](super::takeout::dedup)): capture instants ≤ 2 s apart,
//!   same media class, same aspect ratio (a smaller size is fine), videos of the same length;
//!   only for absolute instants; never for burst members or when more than one asset fits.
//!
//! Importers that may skip a file (Takeout, Finder drops) ask [`Profile::photo_same_photo`]
//! first. Backups always store the phone's original; when it lands as a new asset next to an
//! imported copy (Takeout, shared or dropped file — never two of a device's own photos),
//! [`Profile::settle_same_photo`] keeps the better copy visible (more pixels; ties go to the new
//! one), copies albums, favourite, caption, keywords and location onto it, and hides the other
//! with a link (`p.same`). Nothing is deleted.

use tcore_meta::NodeId;
use tcore_meta::photo::{self, AssetFacts, CaptureTime, K_LOCATION, K_SAME_AS, TimeSource, kind};

use super::Profile;
use super::takeout::dedup;
use crate::error::AppResult;

/// What the library already holds of a photo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamePhoto {
    /// Nothing.
    None,
    /// The same bytes.
    SameContent(NodeId),
    /// The same moment and shape (other bytes: re-encoded, converted, stripped).
    SameMoment(NodeId),
    /// Several could be it (a burst): treated as new.
    Ambiguous,
}

/// The facts the rule compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PhotoShape {
    /// Capture instant (unix ms, UTC); `None` when only a wall-clock or fallback date is known.
    pub instant_ms: Option<i64>,
    /// A video (Live Photos are stills).
    pub video: bool,
    /// Displayed width (0 = unknown).
    pub width: u32,
    /// Displayed height (0 = unknown).
    pub height: u32,
    /// Duration (ms).
    pub duration_ms: u64,
}

impl PhotoShape {
    /// From an asset's facts and capture time (an instant only for times the device's library
    /// or embedded metadata with its zone recorded, or the person set).
    #[must_use]
    pub fn of(facts: &AssetFacts, capture: Option<CaptureTime>) -> Self {
        let instant = capture.filter(|c| match c.source {
            TimeSource::Library | TimeSource::User => true,
            TimeSource::Embedded => c.tz_offset_min.is_some(),
            TimeSource::File | TimeSource::Upload => false,
        });
        Self {
            instant_ms: instant.map(|c| c.utc_ms),
            video: facts.kind & kind::VIDEO != 0,
            width: facts.width,
            height: facts.height,
            duration_ms: facts.duration_ms,
        }
    }
}

/// An imported copy rather than a device's original: Google Takeout or a shared/dropped file.
fn is_copy(source: Option<&str>) -> bool {
    source.is_some_and(|s| s.starts_with("takeout:") || s.starts_with("share:"))
}

/// Source prefix of a photo adopted from another account's contribution to a shared album
/// (`spaces/adopt.rs`).
pub(crate) const ADOPTED_PREFIX: &str = "share:space:";

/// A photo adopted from a shared album's member. Its capture time and size are what that member
/// claimed, so it never takes part in the same-moment rule: a member who guesses when the owner
/// took a photo could otherwise have that photo merged with its own file (put in the shared
/// album, or hidden behind it).
fn is_adopted(source: Option<&str>) -> bool {
    source.is_some_and(|s| s.starts_with(ADOPTED_PREFIX))
}

impl Profile {
    /// The rule: is this photo in the library already? `digest`: the original's SHA-256 if
    /// known; `crowded`: the source itself holds another photo of the same moment (a Takeout
    /// export's burst); `exclude`: an asset not to compare with (the photo itself). Hidden
    /// copies that point to a kept asset (`p.same`) are not candidates.
    ///
    /// # Errors
    ///
    /// Not signed in, database failures.
    pub fn photo_same_photo(
        &self,
        digest: Option<&[u8; 32]>,
        shape: &PhotoShape,
        crowded: bool,
        exclude: Option<NodeId>,
    ) -> AppResult<SamePhoto> {
        if let Some(d) = digest
            && let Some(&a) = self.photo_duplicates(d)?.iter().find(|a| Some(**a) != exclude)
        {
            return Ok(SamePhoto::SameContent(a));
        }
        let Some(t) = shape.instant_ms else { return Ok(SamePhoto::None) };
        let rows: Vec<_> = self
            .photo_rows_in_time_window(t - dedup::WINDOW_MS, t + dedup::WINDOW_MS)?
            .into_iter()
            .filter(|r| Some(r.id) != exclude && !r.trashed)
            .filter(|r| self.photo_asset_attr(r.id, K_SAME_AS).ok().flatten().is_none())
            // Never a photo adopted from a shared album's member (its time is a claim).
            .filter(|r| {
                !self.photo_asset(r.id).is_ok_and(|a| is_adopted(a.facts.source_id.as_deref()))
            })
            .collect();
        let probe = dedup::Probe {
            t_ms: t,
            video: shape.video,
            width: shape.width,
            height: shape.height,
            duration_ms: shape.duration_ms,
        };
        Ok(match dedup::same_moment(&probe, &rows, crowded) {
            dedup::Match::None => SamePhoto::None,
            dedup::Match::One(a) => SamePhoto::SameMoment(a),
            dedup::Match::Ambiguous => SamePhoto::Ambiguous,
        })
    }

    /// A new asset just got its original: if the library already held the same photo under
    /// other bytes, keep the better copy visible, give it the other's albums, favourite,
    /// caption, keywords and location, and hide the other with a link to it. Best effort: a
    /// failure leaves both photos as they are.
    pub(crate) async fn settle_same_photo(
        &self,
        asset: NodeId,
        facts: &AssetFacts,
        capture: Option<CaptureTime>,
    ) {
        let shape = PhotoShape::of(facts, capture);
        if shape.instant_ms.is_none() || is_adopted(facts.source_id.as_deref()) {
            return;
        }
        let Ok(SamePhoto::SameMoment(other)) =
            self.photo_same_photo(None, &shape, false, Some(asset))
        else {
            return;
        };
        let Ok(old) = self.photo_asset(other) else { return };
        // Only a device's original against an imported copy (Google Takeout, a shared or
        // dropped file): two photos of a device's own library are two photos, however close.
        if is_copy(facts.source_id.as_deref()) == is_copy(old.facts.source_id.as_deref()) {
            return;
        }
        let new_area = u64::from(facts.width) * u64::from(facts.height);
        let old_area = u64::from(old.facts.width) * u64::from(old.facts.height);
        let (keep, drop) = if new_area >= old_area { (asset, other) } else { (other, asset) };
        let _ = self.merge_same_photo(keep, drop).await;
    }

    /// Copies what `drop` has and `keep` lacks onto `keep`, then hides `drop` and links it.
    async fn merge_same_photo(&self, keep: NodeId, drop: NodeId) -> AppResult<()> {
        let from = self.photo_asset(drop)?;
        let to = self.photo_asset(keep)?;
        if from.favorite && !to.favorite {
            self.set_photo_favorite(keep, true).await?;
        }
        if to.caption.is_none()
            && let Some(c) = from.caption.as_deref()
        {
            self.set_photo_caption(keep, Some(c)).await?;
        }
        if !from.keywords.is_empty() {
            let mut k = to.keywords.clone();
            k.extend(from.keywords.iter().cloned());
            k.sort();
            k.dedup();
            if k != to.keywords {
                self.set_photo_keywords(keep, &k).await?;
            }
        }
        if self.photo_asset_attr(keep, K_LOCATION)?.is_none()
            && let Some(v) = self.photo_asset_attr(drop, K_LOCATION)?
            && let Ok(g) = photo::GeoPoint::decode(&v)
        {
            self.set_photo_location(keep, Some(g)).await?;
        }
        for album in from.albums.iter().filter(|a| !to.albums.contains(a)) {
            self.add_to_photo_album(*album, &[keep], None).await?;
        }
        self.set_photo_same_as(drop, keep).await?;
        if !from.hidden {
            self.set_photo_hidden(drop, true).await?;
        }
        Ok(())
    }
}
