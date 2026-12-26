//! The 24-word recovery phrase.
//!
//! Encoding: BIP39 with the English word list — 256 bits of entropy plus an 8-bit SHA-256
//! checksum, 11 bits per word. Chosen because the list is designed for this (2048 common
//! words, unique in their first four letters), the checksum catches typos and swapped words
//! before any network round trip, and independent implementations exist in every language.
//!
//! Keys come from the **entropy**, not from the BIP39 seed (PBKDF2 with 2048 rounds): the
//! entropy is already uniformly random, so stretching adds nothing.
//!
//! ```text
//! RK  = HKDF-SHA256(entropy, "", "tdrive/v1/recovery-wrap")   wraps the master key
//! RAK = HKDF-SHA256(entropy, "", "tdrive/v1/recovery-auth")   server stores SHA-256(RAK)
//! ```
//!
//! Parsing is forgiving about form, strict about content: case and whitespace do not matter,
//! any word may be shortened to its first four (or more) letters, and the checksum must
//! verify.

use std::fmt;

use bip39::{Language, Mnemonic};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::CryptoError;
use crate::keys::{RecoveryAuthKey, RecoveryWrapKey};
use crate::rng::SecureRandom;

/// Number of words in a phrase.
pub const WORD_COUNT: usize = 24;
/// Shortest prefix accepted in place of a full word.
pub const MIN_PREFIX: usize = 4;

/// Why a typed phrase was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecoveryPhraseError {
    /// Not 24 words; carries the count found.
    WordCount(usize),
    /// The word at this zero-based position is not in the list and is not a unique prefix.
    UnknownWord(usize),
    /// All words are valid but the checksum does not match (a typo or swapped words).
    Checksum,
}

impl fmt::Display for RecoveryPhraseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WordCount(n) => write!(f, "expected {WORD_COUNT} words, found {n}"),
            Self::UnknownWord(i) => write!(f, "word {} is not a recovery word", i + 1),
            Self::Checksum => f.write_str("the words do not form a valid recovery phrase"),
        }
    }
}

impl std::error::Error for RecoveryPhraseError {}

/// A recovery phrase (its 256-bit entropy). Zeroised on drop; `Debug` is redacted.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryPhrase {
    entropy: [u8; 32],
}

impl RecoveryPhrase {
    /// A new random phrase.
    ///
    /// # Errors
    ///
    /// [`CryptoError::RandomSource`] if the random source fails.
    pub fn generate(rng: &mut impl SecureRandom) -> Result<Self, CryptoError> {
        let mut phrase = Self { entropy: [0; 32] };
        rng.fill(&mut phrase.entropy)?;
        Ok(phrase)
    }

    /// The phrase for given entropy.
    #[must_use]
    pub const fn from_entropy(entropy: [u8; 32]) -> Self {
        Self { entropy }
    }

    /// Parses a phrase typed by the user.
    ///
    /// # Errors
    ///
    /// [`RecoveryPhraseError`] naming the first problem found.
    pub fn parse(text: &str) -> Result<Self, RecoveryPhraseError> {
        let count = text.split_whitespace().count();
        if count != WORD_COUNT {
            return Err(RecoveryPhraseError::WordCount(count));
        }
        let list = Language::English;
        let mut normalized = Zeroizing::new(String::with_capacity(WORD_COUNT * 9));
        for (i, token) in text.split_whitespace().enumerate() {
            let token = Zeroizing::new(token.to_ascii_lowercase());
            let word = if let Some(index) = list.find_word(&token) {
                list.word_list()[usize::from(index)]
            } else {
                let mut matches = list.words_by_prefix_iter(&token);
                match (matches.next(), matches.next()) {
                    (Some(only), None) if token.len() >= MIN_PREFIX => only,
                    _ => return Err(RecoveryPhraseError::UnknownWord(i)),
                }
            };
            if i > 0 {
                normalized.push(' ');
            }
            normalized.push_str(word);
        }
        let mnemonic = Mnemonic::parse_in_normalized(list, &normalized).map_err(|e| match e {
            bip39::Error::BadWordCount(n) => RecoveryPhraseError::WordCount(n),
            bip39::Error::UnknownWord(i) => RecoveryPhraseError::UnknownWord(i),
            _ => RecoveryPhraseError::Checksum,
        })?;
        let (bytes, len) = mnemonic.to_entropy_array();
        let bytes = Zeroizing::new(bytes);
        let entropy = bytes
            .get(..len)
            .and_then(|e| <[u8; 32]>::try_from(e).ok())
            .ok_or(RecoveryPhraseError::WordCount(count))?;
        Ok(Self { entropy })
    }

    /// The 24 words separated by single spaces, for showing to the user once.
    ///
    /// # Panics
    ///
    /// Never: 32 bytes are always valid BIP39 entropy.
    #[must_use]
    pub fn to_words(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(WORD_COUNT * 9));
        // 32 bytes of entropy are always a valid BIP39 input.
        let mnemonic = Mnemonic::from_entropy_in(Language::English, &self.entropy)
            .expect("256-bit entropy is valid BIP39 input");
        for (i, word) in mnemonic.words().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(word);
        }
        out
    }

    /// The raw entropy. Never log it.
    #[must_use]
    pub const fn expose_entropy(&self) -> &[u8; 32] {
        &self.entropy
    }

    /// The key that wraps the master key.
    #[must_use]
    pub fn wrap_key(&self) -> RecoveryWrapKey {
        RecoveryWrapKey::derive(&self.entropy)
    }

    /// The key whose SHA-256 the server stores and that unlocks the recovery flow.
    #[must_use]
    pub fn auth_key(&self) -> RecoveryAuthKey {
        RecoveryAuthKey::derive(&self.entropy)
    }
}

impl fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryPhrase(<redacted>)")
    }
}
// SPDX-License-Identifier: Apache-2.0
