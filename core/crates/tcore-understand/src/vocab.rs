// SPDX-License-Identifier: Apache-2.0
//! Query vocabulary: Slovak words → English concept words, English aliases → concepts, and
//! what a concept matches (analyzer labels with weights, words in recognised text, whether
//! faces or a utility picture count as evidence). The tables are shared with the iOS search
//! (`vocab_data.rs` is generated from the Swift tables).

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::vocab_data::{ALIASES, COLORS, CONCEPTS, SK_STOP, SK_TABLE};

/// What a word expands to.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Expansion {
    /// Folded terms with weights (1 = names exactly this). Labels keep their `_` compounds.
    pub terms: Vec<(String, f32)>,
    /// A face in the picture counts as evidence.
    pub faces: bool,
    /// A utility picture (document, receipt) counts as evidence.
    pub utility: bool,
}

struct Tables {
    sk_exact: HashMap<&'static str, &'static str>,
    sk_stems: HashMap<&'static str, &'static str>,
    aliases: HashMap<&'static str, &'static str>,
    colors: HashMap<&'static str, &'static str>,
    concepts: HashMap<&'static str, usize>,
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut sk_exact = HashMap::new();
        let mut sk_stems = HashMap::new();
        for (forms, english) in SK_TABLE {
            for f in forms.split(' ') {
                if let Some(e) = f.strip_prefix('=') {
                    sk_exact.insert(e, *english);
                } else if f.chars().count() >= 4 {
                    sk_stems.insert(f, *english);
                }
            }
        }
        Tables {
            sk_exact,
            sk_stems,
            aliases: ALIASES.iter().copied().collect(),
            colors: COLORS.iter().copied().collect(),
            concepts: CONCEPTS.iter().enumerate().map(|(i, c)| (c.0, i)).collect(),
        }
    })
}

/// Whether `token` (folded) is a Slovak stop word.
#[must_use]
pub fn is_sk_stop(token: &str) -> bool {
    SK_STOP.contains(&token)
}

/// The English word for a folded Slovak token. `previous` is the English word before it
/// ("mesiac" is a month after "last"/"this", the moon otherwise).
#[must_use]
pub fn english(token: &str, previous: Option<&str>) -> Option<&'static str> {
    if ["mesiac", "mesiaca", "mesiaci", "mesiacom", "mesiace"].contains(&token) {
        return Some(if matches!(previous, Some("last" | "this")) { "month" } else { "moon" });
    }
    let t = tables();
    if let Some(e) = t.sk_exact.get(token) {
        return Some(e);
    }
    let n = token.chars().count();
    if n < 4 {
        return None;
    }
    // Longest stem first: the token itself, then up to four letters shorter ("psik-ovia").
    let mut len = n;
    while len >= 4.max(n.saturating_sub(4)) {
        let prefix: String = token.chars().take(len).collect();
        if let Some(e) = t.sk_stems.get(prefix.as_str()) {
            return Some(e);
        }
        len -= 1;
    }
    None
}

/// Whether an English word (folded) is an alias, a concept or a colour.
#[must_use]
pub fn is_concept(word: &str) -> bool {
    let t = tables();
    t.aliases.contains_key(word) || t.concepts.contains_key(word) || t.colors.contains_key(word)
}

/// What an English word (folded) matches.
#[must_use]
pub fn expand(word: &str) -> Expansion {
    let t = tables();
    let mut out = Expansion::default();
    let mut push = |term: &str, w: f32| {
        let term = crate::textnorm::fold(term);
        if let Some(e) = out.terms.iter_mut().find(|(t, _)| *t == term) {
            e.1 = e.1.max(w);
        } else {
            out.terms.push((term, w));
        }
    };
    push(word, 1.0);
    for p in crate::textnorm::plural_variants(word) {
        push(&p, 0.95);
    }
    if let Some(c) = t.colors.get(word) {
        push(c, 1.0);
    }
    let key = t.aliases.get(word).copied().unwrap_or(word);
    if key != word {
        push(key, 0.95);
    }
    if let Some(i) = t.concepts.get(key) {
        let (_, labels, text, _colors, utility, faces) = CONCEPTS[*i];
        for (l, w) in labels {
            push(l, *w);
        }
        for w in text {
            push(w, 0.8);
        }
        out.faces = faces;
        out.utility = utility;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slovak_words_reach_english_concepts() {
        assert_eq!(english("plaz", None), Some("beach"));
        assert_eq!(english("psikovia", None), Some("dog"));
        assert_eq!(english("psa", None), Some("dog"));
        assert_eq!(english("mesiac", Some("last")), Some("month"));
        assert_eq!(english("mesiac", None), Some("moon"));
        assert_eq!(english("les", None), Some("forest"));
        assert_eq!(english("lesson", None), None, "a short exact form never swallows English");
    }

    #[test]
    fn concepts_expand_to_labels() {
        let e = expand("puppy");
        assert!(e.terms.iter().any(|(t, w)| t == "dog" && *w > 0.9));
        assert!(e.terms.iter().any(|(t, _)| t == "retriever"));
        let s = expand("sunset");
        assert!(s.terms.iter().any(|(t, _)| t == "sunset_sunrise"));
        assert!(expand("people").faces);
        assert!(expand("receipt").utility);
    }
}
