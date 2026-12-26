// SPDX-License-Identifier: Apache-2.0
//! Parsing of Takeout JSON files: per-photo sidecars and album metadata.
//!
//! The schema is not documented by Google. Field names come from what
//! public tools read; every field is optional and unknown
//! fields are ignored.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Largest JSON file that is parsed; bigger files are reported as unreadable.
pub const MAX_JSON_BYTES: u64 = 16 * 1024 * 1024;

/// Valid range for timestamps taken from JSON (1900-01-01 .. 2100-01-01).
pub const MIN_TIMESTAMP: i64 = -2_208_988_800;
/// See [`MIN_TIMESTAMP`].
pub const MAX_TIMESTAMP: i64 = 4_102_444_800;

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawTime {
    timestamp: Option<Flex>,
}

/// Google writes timestamps as strings; some tools write numbers.
#[derive(Deserialize)]
#[serde(untagged)]
enum Flex {
    Str(String),
    Int(i64),
    Float(f64),
}

impl Flex {
    fn secs(&self) -> Option<i64> {
        let v = match self {
            Flex::Str(s) => s
                .trim()
                .parse::<i64>()
                .ok()
                .or_else(|| s.trim().parse::<f64>().ok().map(|f| f as i64))?,
            Flex::Int(i) => *i,
            Flex::Float(f) => *f as i64,
        };
        // 0 is Google's "unknown" placeholder.
        (v != 0 && (MIN_TIMESTAMP..=MAX_TIMESTAMP).contains(&v)).then_some(v)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawGeo {
    latitude: Option<f64>,
    longitude: Option<f64>,
    altitude: Option<f64>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawPerson {
    name: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawJson {
    title: Option<String>,
    description: Option<String>,
    caption: Option<String>,
    #[serde(rename = "photoTakenTime")]
    photo_taken_time: Option<RawTime>,
    #[serde(rename = "creationTime")]
    creation_time: Option<RawTime>,
    #[serde(rename = "photoLastModifiedTime")]
    photo_last_modified_time: Option<RawTime>,
    #[serde(rename = "geoData")]
    geo_data: Option<RawGeo>,
    #[serde(rename = "geoDataExif")]
    geo_data_exif: Option<RawGeo>,
    favorited: Option<bool>,
    archived: Option<bool>,
    trashed: Option<bool>,
    people: Option<Vec<RawPerson>>,
    #[serde(rename = "googlePhotosOrigin")]
    origin: Option<Value>,
    url: Option<String>,
    // album metadata
    access: Option<Value>,
    date: Option<RawTime>,
    #[serde(rename = "albumData")]
    album_data: Option<Value>,
    enrichments: Option<Value>,
    location: Option<Value>,
}

/// A geographic position from a sidecar.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Geo {
    /// Latitude in degrees.
    pub latitude: f64,
    /// Longitude in degrees.
    pub longitude: f64,
    /// Altitude in metres, if given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub altitude: Option<f64>,
}

/// Which JSON field a location came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeoSource {
    /// `geoData`: the position Google Photos shows (may be user-edited).
    GeoData,
    /// `geoDataExif`: the position in the file's own EXIF.
    GeoDataExif,
}

/// Where Google says an item came from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    /// `googlePhotosOrigin.fromPartnerSharing` is present.
    pub partner_shared: bool,
    /// `googlePhotosOrigin.fromSharedAlbum` is present.
    pub from_shared_album: bool,
    /// `mobileUpload`, `webUpload`, `composition`, `driveSyncClientUploader`, ...
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Device folder on the phone (`mobileUpload.deviceFolder.localFolderName`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_folder: Option<String>,
}

/// Parsed per-photo sidecar.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SidecarData {
    /// Original file name (`title`), the only full-length name when Takeout truncates.
    pub title: Option<String>,
    /// Caption.
    pub description: Option<String>,
    /// `photoTakenTime.timestamp` (UTC seconds), `None` if missing/0.
    pub taken: Option<i64>,
    /// `creationTime.timestamp` (upload time).
    pub created: Option<i64>,
    /// `photoLastModifiedTime.timestamp`.
    pub modified: Option<i64>,
    /// Location and which field it came from.
    pub geo: Option<(Geo, GeoSource)>,
    /// `favorited == true`.
    pub favorited: bool,
    /// `archived == true`.
    pub archived: bool,
    /// `trashed == true`.
    pub trashed: bool,
    /// Tagged people (names, sorted, de-duplicated).
    pub people: Vec<String>,
    /// Origin flags.
    pub origin: Origin,
}

/// Parsed album metadata file.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AlbumMeta {
    /// Album title.
    pub title: Option<String>,
    /// Album description.
    pub description: Option<String>,
    /// Album date (seconds), if any.
    pub date: Option<i64>,
    /// `access` field (for example `protected` for shared albums), if any.
    pub access: Option<String>,
}

/// What a JSON file turned out to be.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonKind {
    /// Per-photo sidecar.
    Sidecar(SidecarData),
    /// Album metadata.
    Album(AlbumMeta),
    /// Valid JSON of an unknown shape.
    Unknown,
}

fn geo_from(g: &RawGeo) -> Option<Geo> {
    let (lat, lon) = (g.latitude?, g.longitude?);
    // 0.0/0.0 is Google's "no location". Out-of-range values are garbage.
    if (lat == 0.0 && lon == 0.0)
        || !(-90.0..=90.0).contains(&lat)
        || !(-180.0..=180.0).contains(&lon)
    {
        return None;
    }
    Some(Geo {
        latitude: lat,
        longitude: lon,
        altitude: g.altitude.filter(|a| a.is_finite() && *a != 0.0),
    })
}

fn non_empty(s: Option<String>) -> Option<String> {
    s.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// Parse a Takeout JSON file. `known_album_file` is true when the file name
/// is one of the localised album metadata names.
pub fn parse_json(bytes: &[u8], known_album_file: bool) -> Result<JsonKind, String> {
    let raw: RawJson = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let has_photo_time = raw.photo_taken_time.is_some() || raw.creation_time.is_some();
    let album_markers = raw.access.is_some()
        || raw.album_data.is_some()
        || raw.enrichments.is_some()
        || raw.date.is_some()
        || raw.location.is_some();
    if known_album_file || (!has_photo_time && album_markers) {
        return Ok(JsonKind::Album(AlbumMeta {
            title: non_empty(raw.title),
            description: non_empty(raw.description),
            date: raw.date.and_then(|t| t.timestamp).and_then(|t| t.secs()),
            access: raw.access.and_then(|v| match v {
                Value::String(s) if !s.is_empty() => Some(s),
                _ => None,
            }),
        }));
    }
    if !has_photo_time {
        return Ok(JsonKind::Unknown);
    }
    let geo =
        raw.geo_data.as_ref().and_then(geo_from).map(|g| (g, GeoSource::GeoData)).or_else(|| {
            raw.geo_data_exif.as_ref().and_then(geo_from).map(|g| (g, GeoSource::GeoDataExif))
        });
    let mut origin = Origin::default();
    if let Some(Value::Object(o)) = &raw.origin {
        origin.partner_shared = o.contains_key("fromPartnerSharing");
        origin.from_shared_album = o.contains_key("fromSharedAlbum");
        origin.kind = o.keys().find(|k| !k.starts_with("from")).cloned();
        origin.device_folder = o
            .get("mobileUpload")
            .and_then(|m| m.get("deviceFolder"))
            .and_then(|d| d.get("localFolderName"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }
    let mut people: Vec<String> =
        raw.people.unwrap_or_default().into_iter().filter_map(|p| non_empty(p.name)).collect();
    people.sort();
    people.dedup();
    let secs = |t: Option<RawTime>| t.and_then(|t| t.timestamp).and_then(|t| t.secs());
    Ok(JsonKind::Sidecar(SidecarData {
        title: non_empty(raw.title),
        description: non_empty(raw.description).or_else(|| non_empty(raw.caption)),
        taken: secs(raw.photo_taken_time),
        created: secs(raw.creation_time),
        modified: secs(raw.photo_last_modified_time),
        geo,
        favorited: raw.favorited == Some(true),
        archived: raw.archived == Some(true),
        trashed: raw.trashed == Some(true),
        people,
        origin,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sc(s: &str) -> SidecarData {
        match parse_json(s.as_bytes(), false).unwrap() {
            JsonKind::Sidecar(d) => d,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn full_sidecar() {
        let d = sc(
            r#"{"title":"IMG_1.jpg","description":" hi ","photoTakenTime":{"timestamp":"1557416853","formatted":"x"},
            "creationTime":{"timestamp":"1600000000"},"geoData":{"latitude":48.1,"longitude":17.1,"altitude":150.0},
            "favorited":true,"people":[{"name":"B"},{"name":"A"},{"name":"A"}],
            "googlePhotosOrigin":{"mobileUpload":{"deviceFolder":{"localFolderName":"Camera"}}}}"#,
        );
        assert_eq!(d.taken, Some(1_557_416_853));
        assert_eq!(d.description.as_deref(), Some("hi"));
        assert_eq!(d.people, vec!["A", "B"]);
        assert!(d.favorited);
        assert_eq!(d.geo.as_ref().unwrap().1, GeoSource::GeoData);
        assert_eq!(d.origin.device_folder.as_deref(), Some("Camera"));
        assert_eq!(d.origin.kind.as_deref(), Some("mobileUpload"));
    }

    #[test]
    fn zero_values_are_missing() {
        let d = sc(r#"{"photoTakenTime":{"timestamp":"0"},"creationTime":{"timestamp":"5"},
            "geoData":{"latitude":0.0,"longitude":0.0},"geoDataExif":{"latitude":1.5,"longitude":2.5}}"#);
        assert_eq!(d.taken, None);
        assert_eq!(d.created, Some(5));
        assert_eq!(d.geo.unwrap().1, GeoSource::GeoDataExif);
    }

    #[test]
    fn numeric_timestamp_and_partner() {
        let d = sc(
            r#"{"photoTakenTime":{"timestamp":1557416853},"googlePhotosOrigin":{"fromPartnerSharing":{}}}"#,
        );
        assert_eq!(d.taken, Some(1_557_416_853));
        assert!(d.origin.partner_shared);
    }

    #[test]
    fn album_and_unknown() {
        match parse_json(
            br#"{"title":"Trip","description":"d","access":"protected","date":{"timestamp":"10"}}"#,
            false,
        )
        .unwrap()
        {
            JsonKind::Album(a) => {
                assert_eq!(a.title.as_deref(), Some("Trip"));
                assert_eq!(a.access.as_deref(), Some("protected"));
            }
            o => panic!("{o:?}"),
        }
        assert_eq!(parse_json(b"{}", false).unwrap(), JsonKind::Unknown);
        assert!(matches!(parse_json(b"{}", true).unwrap(), JsonKind::Album(_)));
        assert!(parse_json(b"{broken", false).is_err());
    }
}
