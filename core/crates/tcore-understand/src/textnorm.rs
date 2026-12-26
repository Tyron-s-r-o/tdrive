// SPDX-License-Identifier: Apache-2.0
//! Text folding and tokenisation for English and Slovak (and anything else written in Latin
//! script): case- and diacritics-insensitive.

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

/// Lower-cases, strips diacritics (NFKD, then drops combining marks) and
/// folds a few letters that do not decompose.
#[must_use]
pub fn fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.to_lowercase().nfkd() {
        if is_combining_mark(c) {
            continue;
        }
        match c {
            'ł' => out.push('l'),
            'ø' => out.push('o'),
            'đ' | 'ð' => out.push('d'),
            'ı' => out.push('i'),
            'ß' => out.push_str("ss"),
            'æ' => out.push_str("ae"),
            'œ' => out.push_str("oe"),
            'þ' => out.push_str("th"),
            _ => out.push(c),
        }
    }
    out
}

/// Folded alphanumeric tokens. Single letters are dropped (they are
/// noise from apostrophes and initials); single digits are kept.
#[must_use]
pub fn tokenize(s: &str) -> Vec<String> {
    fold(s)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| {
            !t.is_empty() && (t.chars().count() > 1 || t.chars().all(|c| c.is_ascii_digit()))
        })
        .map(str::to_string)
        .collect()
}

pub(crate) const STOP: &[&str] = &[
    // English
    "an",
    "the",
    "on",
    "in",
    "at",
    "of",
    "with",
    "and",
    "or",
    "to",
    "by",
    "for",
    "from",
    "near",
    "my",
    "me",
    "is",
    "are",
    "some",
    "photo",
    "photos",
    "picture",
    "pictures",
    "image",
    "images",
    "video",
    "videos",
    "all",
    "any",
    "that",
    "this",
    // Slovak (folded)
    "na",
    "vo",
    "so",
    "zo",
    "do",
    "ku",
    "od",
    "pre",
    "po",
    "pri",
    "je",
    "sa",
    "to",
    "aj",
    "ale",
    "ako",
    "alebo",
    "ten",
    "moj",
    "moja",
    "moje",
    "fotka",
    "fotky",
    "foto",
    "fotografia",
    "fotografie",
    "video",
    "videa",
];

/// Content tokens of a query: stop words removed (kept when nothing else is left).
#[must_use]
pub fn query_tokens(q: &str) -> Vec<String> {
    let all = tokenize(q);
    let content: Vec<String> =
        all.iter().filter(|t| !STOP.contains(&t.as_str())).cloned().collect();
    if content.is_empty() { all } else { content }
}

/// Spellings of `t` that differ only by a regular English plural.
#[must_use]
pub fn plural_variants(t: &str) -> Vec<String> {
    let mut v = Vec::new();
    if !t.is_ascii() || t.len() < 3 {
        return v;
    }
    v.push(format!("{t}s"));
    if t.ends_with(['s', 'x', 'z']) || t.ends_with("ch") || t.ends_with("sh") {
        v.push(format!("{t}es"));
    }
    if let Some(b) = t.strip_suffix("ies") {
        v.push(format!("{b}y"));
    }
    if let Some(b) = t.strip_suffix("es") {
        v.push(b.to_string());
    }
    if let Some(b) = t.strip_suffix('s')
        && !t.ends_with("ss")
    {
        v.push(b.to_string());
    }
    if let Some(b) = t.strip_suffix('y') {
        v.push(format!("{b}ies"));
    }
    v
}

/// Light inflection tolerance (Slovak case endings, English suffixes): two
/// tokens match when they share a long common prefix and differ only in a
/// short tail. Tokens shorter than 4 characters never match this way.
#[must_use]
pub fn inflection_match(a: &str, b: &str) -> bool {
    let (la, lb) = (a.chars().count(), b.chars().count());
    let max = la.max(lb);
    if la.min(lb) < 4 {
        return false;
    }
    let p = a.chars().zip(b.chars()).take_while(|(x, y)| x == y).count();
    let allowed = if max <= 5 {
        1
    } else if max < 8 {
        2
    } else {
        3
    };
    p >= 3 && p + allowed >= max
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folds_slovak_and_others() {
        assert_eq!(fold("Žilina"), "zilina");
        assert_eq!(fold("ŠTÚROVO ĽadOvÉ ôsmy Ťažký Ďateľ"), "sturovo ladove osmy tazky datel");
        assert_eq!(fold("Łódź Straße Škoda ǆ"), "lodz strasse skoda dz");
        assert_eq!(fold("Café Zürich"), "cafe zurich");
    }

    #[test]
    fn tokenises() {
        assert_eq!(tokenize("Dog's day, 2026!"), vec!["dog", "day", "2026"]);
        assert_eq!(query_tokens("a dog on the beach at sunset"), vec!["dog", "beach", "sunset"]);
        assert_eq!(query_tokens("the of"), vec!["the", "of"]);
    }

    #[test]
    fn plurals_and_inflection() {
        assert!(plural_variants("dog").contains(&"dogs".to_string()));
        assert!(plural_variants("dogs").contains(&"dog".to_string()));
        assert!(plural_variants("puppies").contains(&"puppy".to_string()));
        assert!(plural_variants("beaches").contains(&"beach".to_string()));
        assert!(inflection_match("bratislava", "bratislave"));
        assert!(inflection_match("bratislave", "bratislavou"));
        assert!(inflection_match("dovolenka", "dovolenkach"));
        assert!(inflection_match("mesto", "mesta"));
        assert!(!inflection_match("sunset", "sunrise"));
        assert!(!inflection_match("winter", "winner"));
        assert!(!inflection_match("cat", "car"));
    }
}
