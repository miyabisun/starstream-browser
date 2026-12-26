//! Cryptographically secure password generator with guaranteed character-class coverage.

use std::fmt;

use rand::Rng;
use serde::{Deserialize, Deserializer, Serialize, Serializer, ser::SerializeStruct};
use zeroize::Zeroizing;

use crate::vaultwarden::SecretString;

pub const PASSWORD_MIN_LENGTH: usize = 8;
pub const PASSWORD_MAX_LENGTH: usize = 128;
pub const PASSWORD_DEFAULT_LENGTH: usize = 20;

const UPPERCASE_ALL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPERCASE_UNAMBIGUOUS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWERCASE_ALL: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LOWERCASE_UNAMBIGUOUS: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
const DIGITS_ALL: &[u8] = b"0123456789";
const DIGITS_UNAMBIGUOUS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*";

/// Bitmask of enabled character classes and ambiguity filter for password generation.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordCharFlags(u8);

impl PasswordCharFlags {
    pub const EMPTY: Self = Self(0);
    pub const UPPERCASE: Self = Self(1 << 0);
    pub const LOWERCASE: Self = Self(1 << 1);
    pub const DIGITS: Self = Self(1 << 2);
    pub const SYMBOLS: Self = Self(1 << 3);
    pub const AVOID_AMBIGUOUS: Self = Self(1 << 4);
    pub const DEFAULT_ALL: Self =
        Self(Self::UPPERCASE.0 | Self::LOWERCASE.0 | Self::DIGITS.0 | Self::SYMBOLS.0);

    pub const fn from_bits_truncate(bits: u8) -> Self {
        Self(bits & 0x1f)
    }

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn with_flag(self, flag: Self, enabled: bool) -> Self {
        if enabled {
            Self(self.0 | flag.0)
        } else {
            Self(self.0 & !flag.0)
        }
    }

    pub const fn contains(self, flag: Self) -> bool {
        (self.0 & flag.0) == flag.0
    }
}

impl Default for PasswordCharFlags {
    fn default() -> Self {
        Self::DEFAULT_ALL
    }
}

/// Configuration options for password generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswordGeneratorOptions {
    pub length: usize,
    pub flags: PasswordCharFlags,
}

impl Default for PasswordGeneratorOptions {
    fn default() -> Self {
        Self {
            length: PASSWORD_DEFAULT_LENGTH,
            flags: PasswordCharFlags::DEFAULT_ALL,
        }
    }
}

impl Serialize for PasswordGeneratorOptions {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("PasswordGeneratorOptions", 6)?;
        s.serialize_field("length", &self.length)?;
        s.serialize_field("uppercase", &self.uppercase())?;
        s.serialize_field("lowercase", &self.lowercase())?;
        s.serialize_field("digits", &self.digits())?;
        s.serialize_field("symbols", &self.symbols())?;
        s.serialize_field("avoid_ambiguous", &self.avoid_ambiguous())?;
        s.end()
    }
}

#[derive(Deserialize)]
struct AlnumFlags {
    uppercase: bool,
    lowercase: bool,
    digits: bool,
}

#[derive(Deserialize)]
struct ExtraFlags {
    symbols: bool,
    avoid_ambiguous: bool,
}

#[derive(Deserialize)]
struct RawPasswordOptions {
    length: usize,
    #[serde(flatten)]
    alnum: AlnumFlags,
    #[serde(flatten)]
    extra: ExtraFlags,
}

impl<'de> Deserialize<'de> for PasswordGeneratorOptions {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawPasswordOptions::deserialize(deserializer)?;
        let flags = PasswordCharFlags::EMPTY
            .with_flag(PasswordCharFlags::UPPERCASE, raw.alnum.uppercase)
            .with_flag(PasswordCharFlags::LOWERCASE, raw.alnum.lowercase)
            .with_flag(PasswordCharFlags::DIGITS, raw.alnum.digits)
            .with_flag(PasswordCharFlags::SYMBOLS, raw.extra.symbols)
            .with_flag(
                PasswordCharFlags::AVOID_AMBIGUOUS,
                raw.extra.avoid_ambiguous,
            );
        Ok(Self {
            length: raw.length,
            flags,
        })
    }
}

/// Errors produced when validating password generator options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PasswordGenError {
    LengthOutOfRange { min: usize, max: usize, got: usize },
    NoCharacterSetsEnabled,
}

impl PasswordGenError {
    pub fn user_facing_message(&self) -> String {
        match self {
            Self::LengthOutOfRange { min, max, .. } => {
                format!("パスワードの長さは {min}〜{max} 文字で指定してください")
            }
            Self::NoCharacterSetsEnabled => {
                "少なくとも 1 つの文字種（大文字・小文字・数字・記号）を選択してください".into()
            }
        }
    }
}

impl fmt::Display for PasswordGenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthOutOfRange { min, max, got } => {
                write!(f, "password length {got} out of range ({min}..={max})")
            }
            Self::NoCharacterSetsEnabled => {
                f.write_str("at least one password character set must be enabled")
            }
        }
    }
}

impl std::error::Error for PasswordGenError {}

impl PasswordGeneratorOptions {
    pub const fn new(length: usize, flags: PasswordCharFlags) -> Self {
        Self { length, flags }
    }

    pub const fn uppercase(self) -> bool {
        self.flags.contains(PasswordCharFlags::UPPERCASE)
    }

    pub const fn lowercase(self) -> bool {
        self.flags.contains(PasswordCharFlags::LOWERCASE)
    }

    pub const fn digits(self) -> bool {
        self.flags.contains(PasswordCharFlags::DIGITS)
    }

    pub const fn symbols(self) -> bool {
        self.flags.contains(PasswordCharFlags::SYMBOLS)
    }

    pub const fn avoid_ambiguous(self) -> bool {
        self.flags.contains(PasswordCharFlags::AVOID_AMBIGUOUS)
    }

    /// Validates option bounds and enabled character pools.
    pub fn validate(&self) -> Result<(), PasswordGenError> {
        if !(PASSWORD_MIN_LENGTH..=PASSWORD_MAX_LENGTH).contains(&self.length) {
            return Err(PasswordGenError::LengthOutOfRange {
                min: PASSWORD_MIN_LENGTH,
                max: PASSWORD_MAX_LENGTH,
                got: self.length,
            });
        }
        if !self.uppercase() && !self.lowercase() && !self.digits() && !self.symbols() {
            return Err(PasswordGenError::NoCharacterSetsEnabled);
        }
        Ok(())
    }

    fn enabled_pools(&self) -> Vec<&'static [u8]> {
        let mut pools = Vec::with_capacity(4);
        if self.uppercase() {
            pools.push(if self.avoid_ambiguous() {
                UPPERCASE_UNAMBIGUOUS
            } else {
                UPPERCASE_ALL
            });
        }
        if self.lowercase() {
            pools.push(if self.avoid_ambiguous() {
                LOWERCASE_UNAMBIGUOUS
            } else {
                LOWERCASE_ALL
            });
        }
        if self.digits() {
            pools.push(if self.avoid_ambiguous() {
                DIGITS_UNAMBIGUOUS
            } else {
                DIGITS_ALL
            });
        }
        if self.symbols() {
            pools.push(SYMBOLS);
        }
        pools
    }
}

/// Samples a uniform index in `0..upper` using rejection sampling (zero modulo bias).
fn uniform_index<R: Rng + ?Sized>(rng: &mut R, upper: usize) -> usize {
    debug_assert!(upper > 0, "upper bound must be non-zero");
    let upper_u64 = upper as u64;
    let zone = u64::MAX - (u64::MAX % upper_u64);
    loop {
        let v = rng.next_u64();
        if v < zone {
            return usize::try_from(v % upper_u64).expect("remainder fits in usize");
        }
    }
}

/// Generates a password using the OS CSPRNG (`rand::rng()`).
pub fn generate_password(
    options: &PasswordGeneratorOptions,
) -> Result<SecretString, PasswordGenError> {
    let mut rng = rand::rng();
    generate_password_with_rng(options, &mut rng)
}

/// Generates a password using the supplied RNG, guaranteeing at least one character from every
/// enabled character class and applying an unbiased Fisher-Yates shuffle.
pub fn generate_password_with_rng<R: Rng + ?Sized>(
    options: &PasswordGeneratorOptions,
    rng: &mut R,
) -> Result<SecretString, PasswordGenError> {
    options.validate()?;
    let pools = options.enabled_pools();
    let total_pool_len: usize = pools.iter().map(|p| p.len()).sum();
    let mut combined = Vec::with_capacity(total_pool_len);
    for pool in &pools {
        combined.extend_from_slice(pool);
    }

    let mut bytes = Zeroizing::new(Vec::with_capacity(options.length));
    for pool in &pools {
        let idx = uniform_index(rng, pool.len());
        bytes.push(pool[idx]);
    }
    while bytes.len() < options.length {
        let idx = uniform_index(rng, combined.len());
        bytes.push(combined[idx]);
    }

    // Fisher-Yates shuffle with unbiased uniform index selection.
    for i in (1..bytes.len()).rev() {
        let j = uniform_index(rng, i + 1);
        bytes.swap(i, j);
    }

    let owned = std::mem::take(&mut *bytes);
    let text = String::from_utf8(owned).expect("all password character pools are valid ASCII");
    Ok(SecretString::new(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_all_character_sets_disabled() {
        let opts = PasswordGeneratorOptions::new(20, PasswordCharFlags::EMPTY);
        assert_eq!(
            generate_password(&opts).unwrap_err(),
            PasswordGenError::NoCharacterSetsEnabled,
            "disabling all character sets must return NoCharacterSetsEnabled"
        );
    }

    #[test]
    fn rejects_out_of_range_lengths_and_accepts_boundaries() {
        for bad_len in [0, 1, 7, 129, 256] {
            let opts = PasswordGeneratorOptions {
                length: bad_len,
                ..Default::default()
            };
            assert_eq!(
                generate_password(&opts).unwrap_err(),
                PasswordGenError::LengthOutOfRange {
                    min: PASSWORD_MIN_LENGTH,
                    max: PASSWORD_MAX_LENGTH,
                    got: bad_len,
                },
                "length {bad_len} must be rejected"
            );
        }

        for good_len in [
            PASSWORD_MIN_LENGTH,
            PASSWORD_DEFAULT_LENGTH,
            PASSWORD_MAX_LENGTH,
        ] {
            let opts = PasswordGeneratorOptions {
                length: good_len,
                ..Default::default()
            };
            let secret = generate_password(&opts).unwrap();
            assert_eq!(
                secret.expose_secret().len(),
                good_len,
                "generated password must match requested length {good_len}"
            );
            assert_eq!(
                format!("{secret:?}"),
                "SecretString(\"[REDACTED]\")",
                "generated SecretString must redact its value in Debug"
            );
        }
    }

    #[test]
    fn excludes_ambiguous_characters_when_requested() {
        const AMBIGUOUS: &[char] = &['0', 'O', 'o', '1', 'l', 'I'];
        let opts = PasswordGeneratorOptions::new(
            128,
            PasswordCharFlags::DEFAULT_ALL.union(PasswordCharFlags::AVOID_AMBIGUOUS),
        );
        for _ in 0..32 {
            let secret = generate_password(&opts).unwrap();
            let s = secret.expose_secret();
            assert_eq!(s.len(), 128, "expected length 128");
            for ch in AMBIGUOUS {
                assert!(
                    !s.contains(*ch),
                    "ambiguous character '{ch}' must be excluded when avoid_ambiguous is true"
                );
            }
        }
    }

    #[test]
    fn guarantees_at_least_one_character_from_every_enabled_class() {
        for mask in 1_u8..=15_u8 {
            let mut flags = PasswordCharFlags::from_bits_truncate(mask);
            if mask % 2 == 0 {
                flags = flags.union(PasswordCharFlags::AVOID_AMBIGUOUS);
            }
            let opts = PasswordGeneratorOptions::new(PASSWORD_MIN_LENGTH, flags);
            for _ in 0..24 {
                let secret = generate_password(&opts).unwrap();
                let s = secret.expose_secret();
                assert_eq!(s.len(), PASSWORD_MIN_LENGTH, "expected length 8");
                if opts.uppercase() {
                    assert!(
                        s.bytes().any(|b| UPPERCASE_ALL.contains(&b)),
                        "missing uppercase char for mask {mask}"
                    );
                } else {
                    assert!(
                        !s.bytes().any(|b| UPPERCASE_ALL.contains(&b)),
                        "unexpected uppercase char for mask {mask}"
                    );
                }
                if opts.lowercase() {
                    assert!(
                        s.bytes().any(|b| LOWERCASE_ALL.contains(&b)),
                        "missing lowercase char for mask {mask}"
                    );
                } else {
                    assert!(
                        !s.bytes().any(|b| LOWERCASE_ALL.contains(&b)),
                        "unexpected lowercase char for mask {mask}"
                    );
                }
                if opts.digits() {
                    assert!(
                        s.bytes().any(|b| DIGITS_ALL.contains(&b)),
                        "missing digit char for mask {mask}"
                    );
                } else {
                    assert!(
                        !s.bytes().any(|b| DIGITS_ALL.contains(&b)),
                        "unexpected digit char for mask {mask}"
                    );
                }
                if opts.symbols() {
                    assert!(
                        s.bytes().any(|b| SYMBOLS.contains(&b)),
                        "missing symbol char for mask {mask}"
                    );
                } else {
                    assert!(
                        !s.bytes().any(|b| SYMBOLS.contains(&b)),
                        "unexpected symbol char for mask {mask}"
                    );
                }
            }
        }
    }

    #[test]
    fn serde_round_trips_flat_password_options_json() {
        let opts = PasswordGeneratorOptions::new(
            24,
            PasswordCharFlags::UPPERCASE
                .union(PasswordCharFlags::DIGITS)
                .union(PasswordCharFlags::AVOID_AMBIGUOUS),
        );
        let json = serde_json::to_value(opts).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "length": 24,
                "uppercase": true,
                "lowercase": false,
                "digits": true,
                "symbols": false,
                "avoid_ambiguous": true
            }),
            "options serialize as flat JSON object"
        );
        let decoded: PasswordGeneratorOptions = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, opts, "options deserialize back identically");
    }
}
