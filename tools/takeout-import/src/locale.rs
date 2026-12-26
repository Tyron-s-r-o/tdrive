// SPDX-License-Identifier: Apache-2.0
//! Tables of names that Google localises or varies.
//!
//! Some entries are confirmed (seen in a public source), others are plausible
//! but were never observed. Unconfirmed
//! entries only ever *add* recognition; none of them changes how a file that
//! is already recognised is treated, except where a comment says so.

use crate::names::nfc_lower;

/// Recognition tables. [`Locale::default`] is what the scanner uses; callers
/// may extend the public vectors before scanning.
#[derive(Debug, Clone)]
pub struct Locale {
    /// Name of the Photos product folder below `Takeout/` (lower-case, NFC).
    pub photos_roots: Vec<String>,
    /// File names of an album's metadata file.
    pub album_metadata_files: Vec<String>,
    /// Non-sidecar JSON files that Takeout puts next to albums or at the root.
    pub ignored_json_files: Vec<String>,
    /// Year-folder templates, NFC lower-case; `{y}` stands for a four-digit year.
    pub year_templates: Vec<String>,
    /// Folder names that mean "trash".
    pub trash_folders: Vec<String>,
    /// Folder names that mean "archive".
    pub archive_folders: Vec<String>,
    /// Folder names that mean "locked folder".
    pub locked_folders: Vec<String>,
    /// Suffixes (including the leading `-`) that mark an edited copy.
    pub edit_suffixes: Vec<String>,
}

fn v(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| nfc_lower(s)).collect()
}

impl Default for Locale {
    fn default() -> Self {
        Locale {
            photos_roots: v(&[
                // Confirmed (takeoutlocalization, immich-go docs): en, fr, it, sk, de, ru, bg.
                "Google Photos",
                "Google Foto",
                "Fotky Google",
                "Google Fotos",
                "Google Фото",
                "Google Снимки",
                // Unconfirmed guesses.
                "Google Fotky",
                "Zdjęcia Google",
                "Google Foto's",
                "Google Fotók",
            ]),
            album_metadata_files: v(&[
                // Confirmed: en, fr, it, sk, de, ru, bg (takeoutlocalization).
                "metadata.json",
                "métadonnées.json",
                "metadati.json",
                "metadáta.json",
                "Metadaten.json",
                "метаданные.json",
                "метаданни.json",
                // Listed in immich-go docs, unconfirmed there.
                "metadatos.json",
                "metadades.json",
            ]),
            ignored_json_files: v(&[
                // Named in Timelinize's source as known non-sidecar files.
                "print-subscriptions.json",
                "shared_album_comments.json",
                "user-generated-memory-titles.json",
            ]),
            year_templates: v(&[
                "Photos from {Y}", // confirmed
                // Everything below is an unconfirmed guess.
                "Fotos von {Y}",
                "Photos de {Y}",
                "Fotos de {Y}",
                "Foto del {Y}",
                "Fotky z roku {Y}",
                "Zdjęcia z {Y}",
                "Foto's uit {Y}",
                "Fényképek, {Y}",
                "Фото за {Y}",
            ]),
            trash_folders: v(&[
                "Trash",
                "Corbeille", // confirmed (immich-go docs)
                "Bin",
                "Papierkorb",
                "Papelera",
                "Cestino",
                "Kôš",
                "Kosz",
                "Prullenbak",
                "Корзина",
            ]),
            archive_folders: v(&["Archive", "Archiv", "Archives", "Archivo", "Archivio", "Архив"]),
            locked_folders: v(&[
                "Locked Folder",
                "Gesperrter Ordner",
                "Dossier verrouillé",
                "Carpeta bloqueada",
                "Cartella bloccata",
            ]),
            edit_suffixes: v(&[
                // Confirmed: gpth extras list, immich-go tests, Ente.
                "-edited",
                "-effects",
                "-smile",
                "-mix",
                "-edytowane",
                "-edytowany",
                "-bearbeitet",
                "-bewerkt",
                "-編集済み",
                "-modificato",
                "-modifié",
                "-editado",
                "-ha editado",
                "-editat",
                // Unconfirmed: listed by google-photos-migrate or guessed.
                "-muokattu",
                "-upravené",
                "-upraveno",
                "-redigeret",
                "-edytowane",
                "-düzenlendi",
                "-已修改",
                "-已編輯",
                "-отредактировано",
                "-измененный",
            ]),
        }
    }
}

impl Locale {
    /// Does `name` (already NFC lower-cased) match a year template? Returns the year.
    pub fn year_folder(&self, name_key: &str) -> Option<i32> {
        for t in &self.year_templates {
            let Some(pos) = t.find("{y}") else { continue };
            let (pre, post) = (&t[..pos], &t[pos + 3..]);
            let Some(rest) = name_key.strip_prefix(pre) else { continue };
            let Some(mid) = rest.strip_suffix(post) else { continue };
            if mid.len() == 4 && mid.bytes().all(|b| b.is_ascii_digit()) {
                let y: i32 = mid.parse().ok()?;
                if (1800..=2100).contains(&y) {
                    return Some(y);
                }
            }
        }
        None
    }

    /// Does `name` look like `<words> YYYY` without being a known template?
    /// Used only to emit a warning (the folder is treated as an album).
    pub fn looks_like_year_folder(&self, name_key: &str) -> bool {
        let b = name_key.as_bytes();
        if b.len() < 6 {
            return false;
        }
        let tail = &name_key[name_key.len() - 4..];
        tail.bytes().all(|c| c.is_ascii_digit())
            && tail.parse::<i32>().is_ok_and(|y| (1990..=2100).contains(&y))
            && name_key[..name_key.len() - 4].ends_with(' ')
            && name_key[..name_key.len() - 4].split_whitespace().count() <= 3
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn year_templates() {
        let l = Locale::default();
        assert_eq!(l.year_folder("photos from 2023"), Some(2023));
        assert_eq!(l.year_folder("fotos von 1999"), Some(1999));
        assert_eq!(l.year_folder("photos from 20233"), None);
        assert_eq!(l.year_folder("summer 2023"), None);
        assert!(l.looks_like_year_folder("summer 2023"));
        assert!(!l.looks_like_year_folder("holiday"));
    }
}
