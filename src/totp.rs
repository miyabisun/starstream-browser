//! RFC 6238 TOTP generator supporting `otpauth://totp/...` URIs and raw `Base32` seeds.

use std::{
    fmt,
    time::{SystemTime, UNIX_EPOCH},
};

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Supported RFC 6238 HMAC hash algorithms.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    fn from_param(value: &str) -> Result<Self, TotpError> {
        match value.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            other => Err(TotpError::UnsupportedAlgorithm(other.to_owned())),
        }
    }
}

/// Generated one-time code with countdown metadata.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct TotpCode {
    pub code: String,
    pub period: u32,
    pub remaining_seconds: u32,
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"[REDACTED]")
            .field("period", &self.period)
            .field("remaining_seconds", &self.remaining_seconds)
            .finish()
    }
}

/// Errors encountered when parsing or generating a TOTP value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TotpError {
    EmptySeed,
    UnsupportedUriScheme,
    UnsupportedOtpType(String),
    MissingSecret,
    InvalidBase32,
    UnsupportedAlgorithm(String),
    InvalidDigits(u8),
    InvalidPeriod,
    SystemClockError,
}

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySeed => f.write_str("TOTP seed is empty"),
            Self::UnsupportedUriScheme => f.write_str("unsupported TOTP URI scheme"),
            Self::UnsupportedOtpType(kind) => write!(f, "unsupported OTP type: {kind}"),
            Self::MissingSecret => f.write_str("missing secret parameter in otpauth URI"),
            Self::InvalidBase32 => f.write_str("invalid Base32 TOTP secret"),
            Self::UnsupportedAlgorithm(alg) => write!(f, "unsupported TOTP algorithm: {alg}"),
            Self::InvalidDigits(d) => write!(f, "unsupported TOTP digits: {d} (expected 6 or 8)"),
            Self::InvalidPeriod => f.write_str("invalid TOTP period"),
            Self::SystemClockError => f.write_str("system clock is before UNIX_EPOCH"),
        }
    }
}

impl std::error::Error for TotpError {}

/// Zeroize-protected in-memory TOTP configuration and decoded secret key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TotpGenerator {
    secret: Vec<u8>,
    #[zeroize(skip)]
    algorithm: TotpAlgorithm,
    #[zeroize(skip)]
    digits: u8,
    #[zeroize(skip)]
    period: u32,
    issuer: Option<String>,
    account_name: Option<String>,
}

impl fmt::Debug for TotpGenerator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpGenerator")
            .field("secret", &"[REDACTED]")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

fn decode_base32_secret(raw: &str) -> Result<Vec<u8>, TotpError> {
    let mut cleaned = Zeroizing::new(Vec::with_capacity(raw.len()));
    let mut saw_padding = false;
    for b in raw.bytes() {
        if matches!(b, b' ' | b'\t' | b'-') {
            continue;
        }
        if b == b'=' {
            saw_padding = true;
            continue;
        }
        if saw_padding {
            return Err(TotpError::InvalidBase32);
        }
        cleaned.push(b);
    }

    if cleaned.is_empty() {
        return Err(TotpError::InvalidBase32);
    }

    let mut out = Vec::with_capacity((cleaned.len() * 5) / 8 + 1);
    let mut bit_buffer = 0_u32;
    let mut bits_in_buffer = 0_u32;

    for &b in cleaned.iter() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a',
            b'2'..=b'7' => 26 + (b - b'2'),
            _ => {
                out.zeroize();
                bit_buffer.zeroize();
                return Err(TotpError::InvalidBase32);
            }
        };
        bit_buffer = (bit_buffer << 5) | u32::from(val);
        bits_in_buffer += 5;
        if bits_in_buffer >= 8 {
            bits_in_buffer -= 8;
            let byte = u8::try_from((bit_buffer >> bits_in_buffer) & 0xff).unwrap_or(0);
            out.push(byte);
        }
    }
    bit_buffer.zeroize();

    if out.is_empty() {
        return Err(TotpError::InvalidBase32);
    }
    Ok(out)
}

fn validate_totp_params(digits: u8, period: u32) -> Result<(), TotpError> {
    if digits != 6 && digits != 8 {
        return Err(TotpError::InvalidDigits(digits));
    }
    if period == 0 || period > 3600 {
        return Err(TotpError::InvalidPeriod);
    }
    Ok(())
}

const fn from_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(10 + (byte - b'a')),
        b'A'..=b'F' => Some(10 + (byte - b'A')),
        _ => None,
    }
}

/// Decodes RFC 3986 percent-encoded path segments without treating `+` as space or `&` as a separator.
fn percent_decode_rfc3986(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%'
            && idx + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (
                from_hex_nibble(bytes[idx + 1]),
                from_hex_nibble(bytes[idx + 2]),
            )
        {
            out.push((hi << 4) | lo);
            idx += 3;
            continue;
        }
        out.push(bytes[idx]);
        idx += 1;
    }
    String::from_utf8(out)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

impl TotpGenerator {
    pub fn from_raw_secret(
        mut secret: Vec<u8>,
        algorithm: TotpAlgorithm,
        digits: u8,
        period: u32,
    ) -> Result<Self, TotpError> {
        if secret.is_empty() {
            return Err(TotpError::EmptySeed);
        }
        if let Err(err) = validate_totp_params(digits, period) {
            secret.zeroize();
            return Err(err);
        }
        Ok(Self {
            secret,
            algorithm,
            digits,
            period,
            issuer: None,
            account_name: None,
        })
    }

    pub fn parse(seed_or_uri: &str) -> Result<Self, TotpError> {
        let trimmed = seed_or_uri.trim();
        if trimmed.is_empty() {
            return Err(TotpError::EmptySeed);
        }

        if let Some((scheme, rest)) = trimmed.split_once("://") {
            if !scheme.eq_ignore_ascii_case("otpauth") {
                return Err(TotpError::UnsupportedUriScheme);
            }
            return Self::parse_otpauth_rest(rest);
        }

        let secret = decode_base32_secret(trimmed)?;
        Self::from_raw_secret(secret, TotpAlgorithm::Sha1, 6, 30)
    }

    fn parse_otpauth_rest(rest: &str) -> Result<Self, TotpError> {
        let (path_part, query_part) = rest.split_once('?').map_or((rest, ""), |(p, q)| (p, q));
        let (otp_type, raw_label) = path_part
            .split_once('/')
            .map_or((path_part, ""), |(t, l)| (t, l));

        if !otp_type.eq_ignore_ascii_case("totp") {
            return Err(TotpError::UnsupportedOtpType(otp_type.to_ascii_lowercase()));
        }

        let decoded_label: Option<String> =
            (!raw_label.is_empty()).then(|| percent_decode_rfc3986(raw_label));

        let (label_issuer, account_name) = match decoded_label.as_deref() {
            Some(lbl) => match lbl.split_once(':') {
                Some((iss, acc)) => (
                    Some(iss.trim().to_owned()).filter(|s| !s.is_empty()),
                    Some(acc.trim().to_owned()).filter(|s| !s.is_empty()),
                ),
                None => (None, Some(lbl.trim().to_owned()).filter(|s| !s.is_empty())),
            },
            None => (None, None),
        };

        let mut secret_b32: Option<Zeroizing<String>> = None;
        let mut algorithm = TotpAlgorithm::Sha1;
        let mut digits = 6_u8;
        let mut period = 30_u32;
        let mut query_issuer: Option<String> = None;

        for (key, value) in url::form_urlencoded::parse(query_part.as_bytes()) {
            let mut val_owned = Zeroizing::new(value.into_owned());
            if key.eq_ignore_ascii_case("secret") {
                secret_b32 = Some(val_owned);
                continue;
            }
            if key.eq_ignore_ascii_case("algorithm") {
                algorithm = TotpAlgorithm::from_param(&val_owned)?;
            } else if key.eq_ignore_ascii_case("digits") {
                let parsed_digits = val_owned
                    .trim()
                    .parse::<u8>()
                    .map_err(|_| TotpError::InvalidDigits(0))?;
                digits = parsed_digits;
            } else if key.eq_ignore_ascii_case("period") {
                let parsed_period = val_owned
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| TotpError::InvalidPeriod)?;
                period = parsed_period;
            } else if key.eq_ignore_ascii_case("issuer") {
                let trimmed_iss = val_owned.trim().to_owned();
                if !trimmed_iss.is_empty() {
                    query_issuer = Some(trimmed_iss);
                }
            }
            val_owned.zeroize();
        }

        validate_totp_params(digits, period)?;
        let raw_secret_str = secret_b32.ok_or(TotpError::MissingSecret)?;
        let secret = decode_base32_secret(&raw_secret_str)?;

        Ok(Self {
            secret,
            algorithm,
            digits,
            period,
            issuer: query_issuer.or(label_issuer),
            account_name,
        })
    }

    pub const fn algorithm(&self) -> TotpAlgorithm {
        self.algorithm
    }

    pub const fn digits(&self) -> u8 {
        self.digits
    }

    pub const fn period(&self) -> u32 {
        self.period
    }

    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }

    pub fn account_name(&self) -> Option<&str> {
        self.account_name.as_deref()
    }

    pub fn generate_at(&self, unix_timestamp_secs: u64) -> TotpCode {
        let period_u64 = u64::from(self.period);
        let counter = unix_timestamp_secs / period_u64;
        let elapsed = u32::try_from(unix_timestamp_secs % period_u64).unwrap_or(0);
        let remaining_seconds = self.period.saturating_sub(elapsed);

        let counter_bytes = counter.to_be_bytes();
        let mut digest = Zeroizing::new(Vec::with_capacity(64));

        match self.algorithm {
            TotpAlgorithm::Sha1 => {
                let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(&self.secret)
                    .expect("HMAC accepts arbitrary key lengths");
                mac.update(&counter_bytes);
                digest.extend_from_slice(&mac.finalize().into_bytes());
            }
            TotpAlgorithm::Sha256 => {
                let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.secret)
                    .expect("HMAC accepts arbitrary key lengths");
                mac.update(&counter_bytes);
                digest.extend_from_slice(&mac.finalize().into_bytes());
            }
            TotpAlgorithm::Sha512 => {
                let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(&self.secret)
                    .expect("HMAC accepts arbitrary key lengths");
                mac.update(&counter_bytes);
                digest.extend_from_slice(&mac.finalize().into_bytes());
            }
        }

        let offset = usize::from(digest[digest.len() - 1] & 0x0f);
        let binary = u32::from_be_bytes([
            digest[offset] & 0x7f,
            digest[offset + 1],
            digest[offset + 2],
            digest[offset + 3],
        ]);
        let modulo = 10_u32.pow(u32::from(self.digits));
        let numeric = binary % modulo;
        let width = usize::from(self.digits);

        TotpCode {
            code: format!("{numeric:0width$}"),
            period: self.period,
            remaining_seconds,
        }
    }

    pub fn generate_now(&self) -> Result<TotpCode, TotpError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| TotpError::SystemClockError)?
            .as_secs();
        Ok(self.generate_at(now))
    }
}

pub fn generate_totp_at(
    seed_or_uri: &str,
    unix_timestamp_secs: u64,
) -> Result<TotpCode, TotpError> {
    let generator = TotpGenerator::parse(seed_or_uri)?;
    Ok(generator.generate_at(unix_timestamp_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc_6238_appendix_b_vectors_for_sha1_sha256_and_sha512() {
        let sha1_key = b"12345678901234567890".to_vec();
        let sha256_key = b"12345678901234567890123456789012".to_vec();
        let sha512_key =
            b"1234567890123456789012345678901234567890123456789012345678901234".to_vec();

        let gen_sha1 =
            TotpGenerator::from_raw_secret(sha1_key, TotpAlgorithm::Sha1, 8, 30).unwrap();
        let gen_sha256 =
            TotpGenerator::from_raw_secret(sha256_key, TotpAlgorithm::Sha256, 8, 30).unwrap();
        let gen_sha512 =
            TotpGenerator::from_raw_secret(sha512_key, TotpAlgorithm::Sha512, 8, 30).unwrap();

        let cases: [(u64, &str, &str, &str); 6] = [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (1_111_111_111, "14050471", "67062674", "99943326"),
            (1_234_567_890, "89005924", "91819424", "93441116"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
            (20_000_000_000, "65353130", "77737706", "47863826"),
        ];

        for (ts, exp_sha1, exp_sha256, exp_sha512) in cases {
            assert_eq!(
                gen_sha1.generate_at(ts).code,
                exp_sha1,
                "RFC 6238 SHA1 vector failed at t={ts}"
            );
            assert_eq!(
                gen_sha256.generate_at(ts).code,
                exp_sha256,
                "RFC 6238 SHA256 vector failed at t={ts}"
            );
            assert_eq!(
                gen_sha512.generate_at(ts).code,
                exp_sha512,
                "RFC 6238 SHA512 vector failed at t={ts}"
            );
        }
    }

    #[test]
    fn parses_otpauth_uri_and_formatted_base32_seeds() {
        let uri = "otpauth://totp/Starstream:alice%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Starstream&algorithm=SHA1&digits=8&period=30";
        let parsed = TotpGenerator::parse(uri).unwrap();
        assert_eq!(parsed.algorithm(), TotpAlgorithm::Sha1, "parsed SHA1");
        assert_eq!(parsed.digits(), 8, "parsed 8 digits");
        assert_eq!(parsed.period(), 30, "parsed 30s period");
        assert_eq!(
            parsed.issuer(),
            Some("Starstream"),
            "parsed issuer parameter"
        );
        assert_eq!(
            parsed.account_name(),
            Some("alice@example.com"),
            "parsed percent-encoded account label"
        );
        let code = parsed.generate_at(59);
        assert_eq!(code.code, "94287082", "URI TOTP matches RFC vector");
        assert_eq!(
            code.remaining_seconds, 1,
            "at t=59 on 30s period, 1s remains"
        );

        let raw = TotpGenerator::parse("gezd-gnbv gy3t qojq gezd gnbv gy3t qojq====").unwrap();
        assert_eq!(raw.digits(), 6, "raw Base32 defaults to 6 digits");
        assert_eq!(
            raw.generate_at(59).code,
            "287082",
            "6-digit truncation matches low 6 digits of RFC vector"
        );
    }

    #[test]
    fn rejects_invalid_parameters_and_redacts_secret_in_debug() {
        assert!(
            matches!(
                TotpGenerator::parse("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP"),
                Err(TotpError::UnsupportedOtpType(_))
            ),
            "HOTP URI must be rejected by TOTP parser"
        );
        assert_eq!(
            TotpGenerator::parse("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&period=0")
                .unwrap_err(),
            TotpError::InvalidPeriod,
            "zero period must be rejected to prevent division by zero"
        );
        assert_eq!(
            TotpGenerator::parse("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=7")
                .unwrap_err(),
            TotpError::InvalidDigits(7),
            "unsupported digit length must be rejected"
        );
        assert_eq!(
            TotpGenerator::parse("0189-invalid-base32").unwrap_err(),
            TotpError::InvalidBase32,
            "invalid Base32 characters must be rejected"
        );

        let valid = TotpGenerator::parse("JBSWY3DPEHPK3PXP").unwrap();
        let dbg = format!("{valid:?}");
        assert!(
            !dbg.contains("JBSWY3DPEHPK3PXP") && !dbg.contains("72"),
            "Debug output must never expose secret material: {dbg}"
        );
    }

    #[test]
    fn decodes_rfc3986_path_labels_preserving_ampersand_and_plus() {
        let literal_uri =
            "otpauth://totp/AT&T:alice+work@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let parsed_literal = TotpGenerator::parse(literal_uri).unwrap();
        assert_eq!(
            parsed_literal.issuer(),
            Some("AT&T"),
            "literal ampersand in path label issuer must not truncate label"
        );
        assert_eq!(
            parsed_literal.account_name(),
            Some("alice+work@example.com"),
            "literal plus in path label account must not turn into space"
        );

        let encoded_uri = "otpauth://totp/AT%26T%3A%20alice%2Bwork%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        let parsed_encoded = TotpGenerator::parse(encoded_uri).unwrap();
        assert_eq!(
            parsed_encoded.issuer(),
            Some("AT&T"),
            "percent-encoded ampersand and colon in path label must decode via RFC 3986"
        );
        assert_eq!(
            parsed_encoded.account_name(),
            Some("alice+work@example.com"),
            "percent-encoded plus in path label must decode to literal +"
        );
    }
}
