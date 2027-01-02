//! Bitwarden / Vaultwarden Prelogin / Token / Sync client, V1 + V2 COSE decryption, and locking.
//!
//! Master passwords, derived keys, access tokens, usernames, passwords, and TOTP seeds are
//! protected with `Zeroize` / `ZeroizeOnDrop`, redacted from `Debug`, and excluded from browser state.

use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aes::{Aes256, cipher::BlockCipherEncrypt};
use aes_gcm::{
    Aes256Gcm, Nonce as AesGcmNonce,
    aead::{Aead, AeadInOut, Generate, KeyInit as AeadKeyInit, Payload},
};
use argon2::{Algorithm as ArgonAlgorithm, Argon2, Params, Version};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL},
};
use cbc::{
    Decryptor, Encryptor,
    cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7},
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value as CborValue;
use coset::{
    Algorithm as CoseAlgorithm, AsCborValue, CborSerializable, ContentType, CoseEncrypt0,
    CoseEncrypt0Builder, CoseKey, CoseKeyBuilder, HeaderBuilder, Label, RegisteredLabel,
    RegisteredLabelWithPrivate,
    iana::{self, CoapContentFormat, EnumI64, KeyOperation},
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use rand::Rng;
use rsa::{Oaep, PrivateKey, pkcs8::DecodePrivateKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    totp::{TotpCode, TotpError, TotpGenerator},
    url_input::{HttpScheme, WebOrigin, sanitize_external_http_url, sanitize_vault_login_uri},
};

pub const BITWARDEN_US_VAULT_URL: &str = "https://vault.bitwarden.com";
pub const BITWARDEN_EU_VAULT_URL: &str = "https://vault.bitwarden.eu";
pub const BITWARDEN_CLIENT_NAME: &str = "desktop";
pub const BITWARDEN_CLIENT_VERSION: &str = "2026.11.5";

const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
const MAX_ARGON2_ITERATIONS: u32 = 64;
const MAX_ARGON2_MEMORY_MIB: u32 = 1024;
const MAX_ARGON2_PARALLELISM: u32 = 32;

const COSE_ALG_XCHACHA20_POLY1305: i64 = -70_000;
const COSE_ALG_XAES_256_GCM: i64 = -70_010;
const COSE_ALG_AES256_CBC_HMAC_SHA256_AEAD: i64 = -70_011;
const CONTENT_TYPE_PADDED_UTF8: &str = "application/x.bitwarden.utf8-padded";
const CONTENT_TYPE_BITWARDEN_LEGACY_KEY: &str = "application/x.bitwarden.legacy-key";
const CONTENT_TYPE_SPKI_PUBLIC_KEY: &str = "application/x.bitwarden.spki-public-key";
const AES256_CBC_HMAC_AEAD_DOMAIN: &[u8] = b"bitwarden.aes256-cbc-hmac-sha256-aead.v1";
const TEXT_PAD_BLOCK_SIZE: usize = 32;
const KEY_ID_LEN: usize = 16;

/// Official Bitwarden cloud region selector (`US` or `EU`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BitwardenRegion {
    #[default]
    Us,
    Eu,
}

impl BitwardenRegion {
    pub const fn vault_url(self) -> &'static str {
        match self {
            Self::Us => BITWARDEN_US_VAULT_URL,
            Self::Eu => BITWARDEN_EU_VAULT_URL,
        }
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::Us => "us",
            Self::Eu => "eu",
        }
    }

    pub fn from_code(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "us" => Some(Self::Us),
            "eu" => Some(Self::Eu),
            _ => None,
        }
    }
}

/// Heap string whose backing bytes are zeroized on drop and redacted in `Debug`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(\"[REDACTED]\")")
    }
}

/// KDF parameters configured on the Bitwarden / Vaultwarden account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KdfConfig {
    Pbkdf2Sha256 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mib: u32,
        parallelism: u32,
    },
}

impl KdfConfig {
    pub fn from_params(
        kdf: Option<u8>,
        iterations: Option<u32>,
        memory_mib: Option<u32>,
        parallelism: Option<u32>,
    ) -> Result<Self, VaultError> {
        match kdf.unwrap_or(0) {
            0 => {
                let iterations = iterations.unwrap_or(600_000);
                if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
                    return Err(VaultError::UnsupportedKdf(format!(
                        "PBKDF2 iterations out of allowed range: {iterations}"
                    )));
                }
                Ok(Self::Pbkdf2Sha256 { iterations })
            }
            1 => {
                let iterations = iterations.unwrap_or(3);
                let memory_mib = memory_mib.unwrap_or(64);
                let parallelism = parallelism.unwrap_or(4);
                if iterations == 0
                    || iterations > MAX_ARGON2_ITERATIONS
                    || memory_mib == 0
                    || memory_mib > MAX_ARGON2_MEMORY_MIB
                    || parallelism == 0
                    || parallelism > MAX_ARGON2_PARALLELISM
                {
                    return Err(VaultError::UnsupportedKdf(
                        "Argon2id parameters out of allowed range".into(),
                    ));
                }
                Ok(Self::Argon2id {
                    iterations,
                    memory_mib,
                    parallelism,
                })
            }
            other => Err(VaultError::UnsupportedKdf(format!(
                "unsupported KDF code: {other}"
            ))),
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
enum SymmetricKeyInner {
    Aes256Cbc {
        enc: [u8; 32],
    },
    Aes256CbcHmac {
        enc: [u8; 32],
        mac: [u8; 32],
    },
    Aes256Gcm {
        key_id: [u8; KEY_ID_LEN],
        enc: [u8; 32],
    },
    XChaCha20Poly1305 {
        key_id: [u8; KEY_ID_LEN],
        enc: [u8; 32],
    },
    XAes256Gcm {
        key_id: [u8; KEY_ID_LEN],
        enc: [u8; 32],
    },
}

/// Bitwarden V1 / V2 symmetric encryption key (`Zeroize` / `ZeroizeOnDrop`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    inner: SymmetricKeyInner,
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let alg = match &self.inner {
            SymmetricKeyInner::Aes256Cbc { .. } => "Aes256Cbc",
            SymmetricKeyInner::Aes256CbcHmac { .. } => "Aes256CbcHmac",
            SymmetricKeyInner::Aes256Gcm { .. } => "Aes256Gcm",
            SymmetricKeyInner::XChaCha20Poly1305 { .. } => "XChaCha20Poly1305",
            SymmetricKeyInner::XAes256Gcm { .. } => "XAes256Gcm",
        };
        f.debug_struct("SymmetricKey")
            .field("algorithm", &alg)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl SymmetricKey {
    pub const fn aes256_cbc(enc: [u8; 32]) -> Self {
        Self {
            inner: SymmetricKeyInner::Aes256Cbc { enc },
        }
    }

    pub const fn aes256_cbc_hmac(enc: [u8; 32], mac: [u8; 32]) -> Self {
        Self {
            inner: SymmetricKeyInner::Aes256CbcHmac { enc, mac },
        }
    }

    pub const fn aes256_gcm(key_id: [u8; KEY_ID_LEN], enc: [u8; 32]) -> Self {
        Self {
            inner: SymmetricKeyInner::Aes256Gcm { key_id, enc },
        }
    }

    pub const fn xchacha20_poly1305(key_id: [u8; KEY_ID_LEN], enc: [u8; 32]) -> Self {
        Self {
            inner: SymmetricKeyInner::XChaCha20Poly1305 { key_id, enc },
        }
    }

    pub const fn xaes256_gcm(key_id: [u8; KEY_ID_LEN], enc: [u8; 32]) -> Self {
        Self {
            inner: SymmetricKeyInner::XAes256Gcm { key_id, enc },
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        match bytes.len() {
            64 => {
                let mut enc = [0_u8; 32];
                let mut mac = [0_u8; 32];
                enc.copy_from_slice(&bytes[..32]);
                mac.copy_from_slice(&bytes[32..64]);
                Ok(Self::aes256_cbc_hmac(enc, mac))
            }
            32 => {
                let mut enc = [0_u8; 32];
                enc.copy_from_slice(bytes);
                Ok(Self::aes256_cbc(enc))
            }
            len if len >= 65 => {
                let unpadded = unpad_bytes(bytes)?;
                Self::from_cose_bytes(unpadded)
            }
            len => Err(VaultError::Crypto(format!(
                "unexpected symmetric key length: {len}"
            ))),
        }
    }

    pub fn from_cose_bytes(cbor: &[u8]) -> Result<Self, VaultError> {
        let mut cose_key = CoseKey::from_slice(cbor)
            .map_err(|_| VaultError::Crypto("invalid COSE_Key CBOR encoding".into()))?;
        if cose_key.kty != coset::KeyType::Assigned(iana::KeyType::Symmetric) {
            zeroize_cose_key_params(&mut cose_key);
            return Err(VaultError::Crypto(
                "COSE_Key kty must be Symmetric (4)".into(),
            ));
        }

        let mut allows_decrypt = cose_key.key_ops.is_empty();
        for op in &cose_key.key_ops {
            match op {
                RegisteredLabel::Assigned(KeyOperation::Decrypt | KeyOperation::UnwrapKey) => {
                    allows_decrypt = true;
                }
                RegisteredLabel::Assigned(KeyOperation::Encrypt | KeyOperation::WrapKey) => {}
                _ => {
                    zeroize_cose_key_params(&mut cose_key);
                    return Err(VaultError::Crypto(
                        "unsupported COSE_Key operation in key_ops".into(),
                    ));
                }
            }
        }
        if !allows_decrypt {
            zeroize_cose_key_params(&mut cose_key);
            return Err(VaultError::Crypto(
                "COSE_Key key_ops does not permit Decrypt or UnwrapKey".into(),
            ));
        }

        let Ok(key_id): Result<[u8; KEY_ID_LEN], _> = cose_key.key_id.as_slice().try_into() else {
            zeroize_cose_key_params(&mut cose_key);
            return Err(VaultError::Crypto("COSE_Key kid must be 16 bytes".into()));
        };
        let alg = cose_key.alg.clone();

        let k_label = Label::Int(iana::SymmetricKeyParameter::K.to_i64());
        let raw_k: Zeroizing<Vec<u8>> = {
            let Some(found) = cose_key.params.iter().find_map(|(lbl, val)| {
                if *lbl == k_label
                    && let CborValue::Bytes(bytes) = val
                {
                    return Some(Zeroizing::new(bytes.clone()));
                }
                None
            }) else {
                zeroize_cose_key_params(&mut cose_key);
                return Err(VaultError::Crypto(
                    "missing symmetric key parameter k (-1)".into(),
                ));
            };
            zeroize_cose_key_params(&mut cose_key);
            found
        };

        let alg = alg
            .as_ref()
            .ok_or_else(|| VaultError::Crypto("missing COSE_Key alg".into()))?;

        match alg {
            CoseAlgorithm::Assigned(iana::Algorithm::A256GCM) => {
                let enc: [u8; 32] = raw_k.as_slice().try_into().map_err(|_| {
                    VaultError::Crypto("A256GCM COSE_Key requires 32-byte k".into())
                })?;
                Ok(Self::aes256_gcm(key_id, enc))
            }
            CoseAlgorithm::PrivateUse(COSE_ALG_XCHACHA20_POLY1305) => {
                let enc: [u8; 32] = raw_k.as_slice().try_into().map_err(|_| {
                    VaultError::Crypto("XChaCha20-Poly1305 COSE_Key requires 32-byte k".into())
                })?;
                Ok(Self::xchacha20_poly1305(key_id, enc))
            }
            CoseAlgorithm::PrivateUse(COSE_ALG_XAES_256_GCM) => {
                let enc: [u8; 32] = raw_k.as_slice().try_into().map_err(|_| {
                    VaultError::Crypto("XAES-256-GCM COSE_Key requires 32-byte k".into())
                })?;
                Ok(Self::xaes256_gcm(key_id, enc))
            }
            CoseAlgorithm::PrivateUse(COSE_ALG_AES256_CBC_HMAC_SHA256_AEAD) => {
                if raw_k.len() != 64 {
                    return Err(VaultError::Crypto(
                        "AES-256-CBC-HMAC-SHA256-AEAD COSE_Key requires 64-byte k".into(),
                    ));
                }
                let expected_kid = rfc9679_symmetric_key_id(&raw_k);
                if key_id != expected_kid {
                    return Err(VaultError::Crypto(
                        "AES-256-CBC-HMAC-SHA256-AEAD COSE_Key kid does not match RFC 9679 thumbprint"
                            .into(),
                    ));
                }
                let mut enc = [0_u8; 32];
                let mut mac = [0_u8; 32];
                enc.copy_from_slice(&raw_k[..32]);
                mac.copy_from_slice(&raw_k[32..64]);
                Ok(Self::aes256_cbc_hmac(enc, mac))
            }
            _ => Err(VaultError::Crypto(
                "unsupported COSE_Key symmetric algorithm".into(),
            )),
        }
    }

    pub fn to_cose_bytes(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let mut cose_key = self.build_raw_cose_key()?;
        serialize_and_zeroize_cose_key(&mut cose_key)
    }

    fn build_raw_cose_key(&self) -> Result<CoseKey, VaultError> {
        let (key_bytes, key_id, alg): (Zeroizing<Vec<u8>>, [u8; KEY_ID_LEN], CoseAlgorithm) =
            match &self.inner {
                SymmetricKeyInner::Aes256Cbc { .. } => {
                    return Err(VaultError::Crypto(
                        "legacy unauthenticated AES-256-CBC key has no COSE_Key representation"
                            .into(),
                    ));
                }
                SymmetricKeyInner::Aes256CbcHmac { enc, mac } => {
                    let mut comp = Zeroizing::new(Vec::with_capacity(64));
                    comp.extend_from_slice(enc);
                    comp.extend_from_slice(mac);
                    let kid = rfc9679_symmetric_key_id(&comp);
                    (
                        comp,
                        kid,
                        RegisteredLabelWithPrivate::PrivateUse(
                            COSE_ALG_AES256_CBC_HMAC_SHA256_AEAD,
                        ),
                    )
                }
                SymmetricKeyInner::Aes256Gcm { key_id, enc } => (
                    Zeroizing::new(enc.to_vec()),
                    *key_id,
                    RegisteredLabelWithPrivate::Assigned(iana::Algorithm::A256GCM),
                ),
                SymmetricKeyInner::XChaCha20Poly1305 { key_id, enc } => (
                    Zeroizing::new(enc.to_vec()),
                    *key_id,
                    RegisteredLabelWithPrivate::PrivateUse(COSE_ALG_XCHACHA20_POLY1305),
                ),
                SymmetricKeyInner::XAes256Gcm { key_id, enc } => (
                    Zeroizing::new(enc.to_vec()),
                    *key_id,
                    RegisteredLabelWithPrivate::PrivateUse(COSE_ALG_XAES_256_GCM),
                ),
            };

        let mut cose_key = CoseKeyBuilder::new_symmetric_key(key_bytes.to_vec())
            .key_id(key_id.to_vec())
            .add_key_op(KeyOperation::Decrypt)
            .add_key_op(KeyOperation::Encrypt)
            .add_key_op(KeyOperation::WrapKey)
            .add_key_op(KeyOperation::UnwrapKey)
            .build();
        cose_key.alg = Some(alg);
        Ok(cose_key)
    }

    pub fn to_encoded_bytes(&self) -> Zeroizing<Vec<u8>> {
        match &self.inner {
            SymmetricKeyInner::Aes256Cbc { enc } => Zeroizing::new(enc.to_vec()),
            SymmetricKeyInner::Aes256CbcHmac { enc, mac } => {
                let mut buf = Zeroizing::new(Vec::with_capacity(64));
                buf.extend_from_slice(enc);
                buf.extend_from_slice(mac);
                buf
            }
            _ => {
                let mut raw = self.to_cose_bytes().unwrap_or_default();
                let _ = pad_bytes(&mut raw, 65);
                raw
            }
        }
    }
}

/// Errors produced by Bitwarden authentication, decryption, or matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultError {
    SessionExpired,
    Locked,
    InsecureServerUrl(String),
    InvalidInput(String),
    Network(String),
    Unauthorized(String),
    TwoFactorRequired,
    ClientVersionRejected(String),
    DeviceVerificationRequired(String),
    RateLimited(String),
    UnsupportedKdf(String),
    Crypto(String),
    OriginMismatch,
    ItemNotFound(String),
    McpFolderNotAllowed,
}

impl VaultError {
    pub fn user_facing_message(&self) -> String {
        match self {
            Self::TwoFactorRequired => "二要素認証コードを入力してください".into(),
            Self::ClientVersionRejected(_) => {
                "クライアントバージョンがサーバー要件を満たしていません".into()
            }
            Self::DeviceVerificationRequired(_) => {
                "新しい端末またはメールアドレスの確認が必要です（確認メールまたは二要素認証設定を確認してください）".into()
            }
            Self::RateLimited(_) => {
                "試行回数の上限に達しました。しばらく待ってから再試行してください".into()
            }
            Self::Unauthorized(detail) => {
                let lower = detail.to_ascii_lowercase();
                if lower.contains("two-factor") || lower.contains("invalid token") {
                    "二要素認証コードが正しくありません".into()
                } else if lower.contains("invalid email or master password")
                    || lower.contains("invalid master password")
                {
                    "メールアドレスまたはマスターパスワードが正しくありません".into()
                } else {
                    format!("認証に失敗しました ({detail})")
                }
            }
            Self::InsecureServerUrl(_) => {
                "独自サーバーには HTTPS URL（ローカル開発用 loopback のみ HTTP 可）を指定してください".into()
            }
            Self::InvalidInput(msg) => format!("入力内容を確認してください ({msg})"),
            Self::Network(msg) => format!("サーバーへ接続できませんでした ({msg})"),
            Self::UnsupportedKdf(_) | Self::Crypto(_) => {
                "保管庫データの復号に失敗しました".into()
            }
            Self::SessionExpired=>"Bitwarden のセッションが失効しました".into(),Self::Locked => "Bitwarden が施錠されています".into(),
            Self::OriginMismatch => "現在のページ URL が登録項目と一致しません".into(),
            Self::ItemNotFound(_) => "対象のログイン項目が見つかりません".into(),
            Self::McpFolderNotAllowed => {
                "このフォルダのログイン項目は MCP からの自動入力が許可されていません".into()
            }
        }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionExpired => f.write_str("session expired"),
            Self::Locked => f.write_str("vault is locked"),
            Self::InsecureServerUrl(msg) => write!(f, "insecure Bitwarden server URL: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid Bitwarden input: {msg}"),
            Self::Network(msg) => write!(f, "Bitwarden network error: {msg}"),
            Self::Unauthorized(msg) => write!(f, "Bitwarden authentication failed: {msg}"),
            Self::TwoFactorRequired => f.write_str("two-factor code required"),
            Self::ClientVersionRejected(msg) => write!(f, "client version rejected: {msg}"),
            Self::DeviceVerificationRequired(msg) => {
                write!(f, "device or email verification required: {msg}")
            }
            Self::RateLimited(msg) => write!(f, "rate limited: {msg}"),
            Self::UnsupportedKdf(msg) => write!(f, "unsupported KDF configuration: {msg}"),
            Self::Crypto(msg) => write!(f, "vault decryption failed: {msg}"),
            Self::OriginMismatch => f.write_str("current page origin does not match vault item"),
            Self::ItemNotFound(id) => write!(f, "vault item not found: {id}"),
            Self::McpFolderNotAllowed => {
                f.write_str("vault item folder is not allowed for MCP autofill")
            }
        }
    }
}

impl std::error::Error for VaultError {}

fn zeroize_cose_key_params(cose_key: &mut CoseKey) {
    cose_key.key_id.zeroize();
    for (_, val) in &mut cose_key.params {
        if let CborValue::Bytes(bytes) = val {
            bytes.zeroize();
        }
    }
}

fn zeroize_cbor_value(val: &mut CborValue) {
    match val {
        CborValue::Bytes(bytes) => bytes.zeroize(),
        CborValue::Text(text) => text.zeroize(),
        CborValue::Array(items) => {
            for item in items {
                zeroize_cbor_value(item);
            }
        }
        CborValue::Map(entries) => {
            for (k, v) in entries {
                zeroize_cbor_value(k);
                zeroize_cbor_value(v);
            }
        }
        CborValue::Tag(_, inner) => zeroize_cbor_value(inner),
        _ => {}
    }
}

fn serialize_and_zeroize_cose_key(
    cose_key: &mut CoseKey,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let owned = std::mem::take(cose_key);
    zeroize_cose_key_params(cose_key);
    let mut cbor_val = owned
        .to_cbor_value()
        .map_err(|_| VaultError::Crypto("COSE_Key CBOR conversion failed".into()))?;
    let mut buf = Zeroizing::new(Vec::with_capacity(128));
    let write_res = ciborium::into_writer(&cbor_val, &mut *buf);
    zeroize_cbor_value(&mut cbor_val);
    write_res.map_err(|_| VaultError::Crypto("COSE_Key CBOR serialization failed".into()))?;
    Ok(buf)
}

fn rfc9679_symmetric_key_id(key_bytes: &[u8]) -> [u8; KEY_ID_LEN] {
    // RFC 9679 / RFC 8949 §4.2.1 canonical CBOR map `{ 1: 4, -1: bstr(key_bytes) }`.
    // CBOR-encoded `1` is `[0x01]` and `-1` is `[0x20]`, so `1` sorts lexicographically first.
    let mut map = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(4.into())),
        (
            CborValue::Integer((-1).into()),
            CborValue::Bytes(key_bytes.to_vec()),
        ),
    ]);
    let mut cbor_buf = Zeroizing::new(Vec::with_capacity(key_bytes.len() + 12));
    ciborium::into_writer(&map, &mut *cbor_buf)
        .expect("CBOR encoding of RFC 9679 symmetric key thumbprint map cannot fail");
    if let CborValue::Map(entries) = &mut map {
        for (_, val) in entries {
            if let CborValue::Bytes(b) = val {
                b.zeroize();
            }
        }
    }
    let digest = Sha256::digest(&cbor_buf);
    let mut kid = [0_u8; KEY_ID_LEN];
    kid.copy_from_slice(&digest[..KEY_ID_LEN]);
    kid
}

pub fn pad_bytes(bytes: &mut Vec<u8>, min_length: usize) -> Result<(), VaultError> {
    let pad_len = min_length.saturating_sub(bytes.len()).max(1);
    let pad_byte = u8::try_from(pad_len)
        .map_err(|_| VaultError::Crypto("padding length exceeds 255 bytes".into()))?;
    let padded_len = min_length.max(bytes.len() + 1);
    bytes.resize(padded_len, pad_byte);
    Ok(())
}

pub fn unpad_bytes(padded: &[u8]) -> Result<&[u8], VaultError> {
    let pad_len = usize::from(
        *padded
            .last()
            .ok_or_else(|| VaultError::Crypto("empty padded payload".into()))?,
    );
    if pad_len == 0 || pad_len > padded.len() {
        return Err(VaultError::Crypto("invalid byte padding length".into()));
    }
    Ok(&padded[..padded.len() - pad_len])
}

fn xaes_256_gcm_derive_subkey(key: &[u8; 32], nonce_prefix: &[u8; 12]) -> Zeroizing<[u8; 32]> {
    let cipher = Aes256::new(key.into());
    let mut l_block = aes::Block::default();
    cipher.encrypt_block(&mut l_block);

    let msb = (l_block[0] & 0x80) != 0;
    let mut k1 = Zeroizing::new([0_u8; 16]);
    let mut carry = 0_u8;
    for idx in (0..16).rev() {
        let b = l_block[idx];
        k1[idx] = (b << 1) | carry;
        carry = b >> 7;
    }
    if msb {
        k1[15] ^= 0x87;
    }
    l_block.zeroize();

    let mut derived = Zeroizing::new([0_u8; 32]);
    for (counter, out_range) in [(1_u8, 0..16), (2_u8, 16..32)] {
        let mut m_block = aes::Block::default();
        m_block[0] = 0x00;
        m_block[1] = counter;
        m_block[2] = b'X';
        m_block[3] = 0x00;
        m_block[4..16].copy_from_slice(nonce_prefix);
        for i in 0..16 {
            m_block[i] ^= k1[i];
        }
        cipher.encrypt_block(&mut m_block);
        derived[out_range].copy_from_slice(&m_block);
        m_block.zeroize();
    }
    derived
}

pub fn xaes_256_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let prefix: &[u8; 12] = nonce[..12]
        .try_into()
        .expect("first 12 bytes of 24-byte nonce");
    let tail: [u8; 12] = nonce[12..]
        .try_into()
        .expect("last 12 bytes of 24-byte nonce");
    let derived_key = xaes_256_gcm_derive_subkey(key, prefix);
    let gcm = Aes256Gcm::new((&*derived_key).into());
    gcm.encrypt(
        &AesGcmNonce::from(tail),
        Payload {
            msg: plaintext,
            aad,
        },
    )
    .map_err(|_| VaultError::Crypto("XAES-256-GCM encryption failed".into()))
}

pub fn xaes_256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext_and_tag: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let prefix: &[u8; 12] = nonce[..12]
        .try_into()
        .expect("first 12 bytes of 24-byte nonce");
    let tail: [u8; 12] = nonce[12..]
        .try_into()
        .expect("last 12 bytes of 24-byte nonce");
    let derived_key = xaes_256_gcm_derive_subkey(key, prefix);
    let gcm = Aes256Gcm::new((&*derived_key).into());
    gcm.decrypt(
        &AesGcmNonce::from(tail),
        Payload {
            msg: ciphertext_and_tag,
            aad,
        },
    )
    .map(Zeroizing::new)
    .map_err(|_| VaultError::Crypto("XAES-256-GCM authentication failed".into()))
}

fn aes256_cbc_hmac_aead_mac(
    mac_key: &[u8; 32],
    iv: &[u8; 16],
    cbc_ciphertext: &[u8],
    aad: &[u8],
) -> Result<hmac::digest::Output<Hmac<Sha256>>, VaultError> {
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(mac_key)
        .map_err(|_| VaultError::Crypto("HMAC key init failed".into()))?;
    mac.update(AES256_CBC_HMAC_AEAD_DOMAIN);
    mac.update(iv);
    mac.update(&(cbc_ciphertext.len() as u64).to_be_bytes());
    mac.update(cbc_ciphertext);
    mac.update(&(aad.len() as u64).to_be_bytes());
    mac.update(aad);
    Ok(mac.finalize().into_bytes())
}

fn aes256_cbc_hmac_aead_encrypt(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    iv: &[u8; 16],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, VaultError> {
    let mut cbc_ct =
        Encryptor::<Aes256>::new(enc_key.into(), iv.into()).encrypt_padded_vec::<Pkcs7>(plaintext);
    let tag = aes256_cbc_hmac_aead_mac(mac_key, iv, &cbc_ct, aad)?;
    cbc_ct.extend_from_slice(&tag);
    Ok(cbc_ct)
}

fn aes256_cbc_hmac_aead_decrypt(
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext_and_mac: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if ciphertext_and_mac.len() < 32 {
        return Err(VaultError::Crypto(
            "AES-256-CBC-HMAC-AEAD ciphertext shorter than 32-byte MAC".into(),
        ));
    }
    let (cbc_ct, received_mac) = ciphertext_and_mac.split_at(ciphertext_and_mac.len() - 32);
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(mac_key)
        .map_err(|_| VaultError::Crypto("HMAC key init failed".into()))?;
    mac.update(AES256_CBC_HMAC_AEAD_DOMAIN);
    mac.update(iv);
    mac.update(&(cbc_ct.len() as u64).to_be_bytes());
    mac.update(cbc_ct);
    mac.update(&(aad.len() as u64).to_be_bytes());
    mac.update(aad);
    mac.verify_slice(received_mac)
        .map_err(|_| VaultError::Crypto("AES-256-CBC-HMAC-AEAD MAC verification failed".into()))?;
    aes_cbc_decrypt(enc_key, iv, cbc_ct)
}

fn encrypt_cose_type7_with_header(
    payload_bytes: &[u8],
    header_builder: HeaderBuilder,
    nonce: &[u8],
    key: &SymmetricKey,
) -> Result<String, VaultError> {
    let (alg, key_id): (CoseAlgorithm, [u8; KEY_ID_LEN]) = match &key.inner {
        SymmetricKeyInner::Aes256Cbc { .. } => {
            return Err(VaultError::Crypto(
                "legacy AES-256-CBC key cannot produce Type 7 CoseEncrypt0".into(),
            ));
        }
        SymmetricKeyInner::Aes256CbcHmac { enc, mac } => {
            let mut comp = Zeroizing::new([0_u8; 64]);
            comp[..32].copy_from_slice(enc);
            comp[32..].copy_from_slice(mac);
            (
                RegisteredLabelWithPrivate::PrivateUse(COSE_ALG_AES256_CBC_HMAC_SHA256_AEAD),
                rfc9679_symmetric_key_id(&*comp),
            )
        }
        SymmetricKeyInner::Aes256Gcm { key_id, .. } => (
            RegisteredLabelWithPrivate::Assigned(iana::Algorithm::A256GCM),
            *key_id,
        ),
        SymmetricKeyInner::XChaCha20Poly1305 { key_id, .. } => (
            RegisteredLabelWithPrivate::PrivateUse(COSE_ALG_XCHACHA20_POLY1305),
            *key_id,
        ),
        SymmetricKeyInner::XAes256Gcm { key_id, .. } => (
            RegisteredLabelWithPrivate::PrivateUse(COSE_ALG_XAES_256_GCM),
            *key_id,
        ),
    };

    let mut protected = header_builder.key_id(key_id.to_vec()).build();
    protected.alg = Some(alg);

    let mut seal_err: Option<VaultError> = None;
    let msg = CoseEncrypt0Builder::new()
        .protected(protected)
        .unprotected(HeaderBuilder::new().iv(nonce.to_vec()).build())
        .create_ciphertext(payload_bytes, &[], |plain, aad| {
            let res = match &key.inner {
                SymmetricKeyInner::Aes256Gcm { enc, .. } => {
                    let Ok(iv): Result<[u8; 12], _> = nonce.try_into() else {
                        seal_err = Some(VaultError::Crypto("A256GCM requires 12-byte IV".into()));
                        return Vec::new();
                    };
                    Aes256Gcm::new(enc.into())
                        .encrypt(&AesGcmNonce::from(iv), Payload { msg: plain, aad })
                        .map_err(|_| VaultError::Crypto("A256GCM seal failed".into()))
                }
                SymmetricKeyInner::XChaCha20Poly1305 { enc, .. } => {
                    let Ok(iv): Result<[u8; 24], _> = nonce.try_into() else {
                        seal_err = Some(VaultError::Crypto(
                            "XChaCha20-Poly1305 requires 24-byte IV".into(),
                        ));
                        return Vec::new();
                    };
                    XChaCha20Poly1305::new(enc.into())
                        .encrypt(&XNonce::from(iv), Payload { msg: plain, aad })
                        .map_err(|_| VaultError::Crypto("XChaCha20-Poly1305 seal failed".into()))
                }
                SymmetricKeyInner::XAes256Gcm { enc, .. } => {
                    let Ok(iv): Result<&[u8; 24], _> = nonce.try_into() else {
                        seal_err = Some(VaultError::Crypto(
                            "XAES-256-GCM requires 24-byte IV".into(),
                        ));
                        return Vec::new();
                    };
                    xaes_256_gcm_encrypt(enc, iv, plain, aad)
                }
                SymmetricKeyInner::Aes256CbcHmac { enc, mac } => {
                    let Ok(iv): Result<&[u8; 16], _> = nonce.try_into() else {
                        seal_err = Some(VaultError::Crypto(
                            "AES-256-CBC-HMAC-AEAD requires 16-byte IV".into(),
                        ));
                        return Vec::new();
                    };
                    aes256_cbc_hmac_aead_encrypt(enc, mac, iv, plain, aad)
                }
                SymmetricKeyInner::Aes256Cbc { .. } => unreachable!(),
            };
            match res {
                Ok(ct) => ct,
                Err(err) => {
                    seal_err = Some(err);
                    Vec::new()
                }
            }
        })
        .build();

    if let Some(err) = seal_err {
        return Err(err);
    }
    let encoded = msg
        .to_vec()
        .map_err(|_| VaultError::Crypto("CoseEncrypt0 CBOR encode failed".into()))?;
    Ok(format!("7.{}", B64.encode(encoded)))
}

pub fn encrypt_cose_type7_utf8(
    plaintext: &str,
    nonce: &[u8],
    key: &SymmetricKey,
) -> Result<String, VaultError> {
    let mut padded = Zeroizing::new(plaintext.as_bytes().to_vec());
    let min_len = TEXT_PAD_BLOCK_SIZE * (1 + (padded.len() / TEXT_PAD_BLOCK_SIZE));
    pad_bytes(&mut padded, min_len)?;
    let header = HeaderBuilder::new().content_type(CONTENT_TYPE_PADDED_UTF8.to_owned());
    encrypt_cose_type7_with_header(&padded, header, nonce, key)
}

/// Encrypts a UTF-8 string using an authenticated V1 Type 2 or V2 COSE Type 7 cipher string
/// with a fresh CSPRNG IV/nonce matching `key`'s algorithm.
pub fn encrypt_cipher_utf8(plaintext: &str, key: &SymmetricKey) -> Result<String, VaultError> {
    let mut rng = rand::rng();
    match &key.inner {
        SymmetricKeyInner::Aes256CbcHmac { .. } => {
            let mut iv = [0_u8; 16];
            rng.fill_bytes(&mut iv);
            encrypt_type2(plaintext.as_bytes(), &iv, key)
        }
        SymmetricKeyInner::Aes256Gcm { .. } => {
            let mut nonce = [0_u8; 12];
            rng.fill_bytes(&mut nonce);
            encrypt_cose_type7_utf8(plaintext, &nonce, key)
        }
        SymmetricKeyInner::XChaCha20Poly1305 { .. } | SymmetricKeyInner::XAes256Gcm { .. } => {
            let mut nonce = [0_u8; 24];
            rng.fill_bytes(&mut nonce);
            encrypt_cose_type7_utf8(plaintext, &nonce, key)
        }
        SymmetricKeyInner::Aes256Cbc { .. } => Err(VaultError::Crypto(
            "legacy unauthenticated AES-256-CBC key cannot encrypt cipher strings".into(),
        )),
    }
}

pub fn encrypt_cose_type7_bytes(
    plaintext: &[u8],
    as_cose_key: bool,
    nonce: &[u8],
    key: &SymmetricKey,
) -> Result<String, VaultError> {
    let fmt = if as_cose_key {
        CoapContentFormat::CoseKey
    } else {
        CoapContentFormat::OctetStream
    };
    let header = HeaderBuilder::new().content_format(fmt);
    encrypt_cose_type7_with_header(plaintext, header, nonce, key)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CosePayloadKind {
    PaddedUtf8,
    CoseKey,
    RawBytes,
}

fn classify_cose_content_type(
    content_type: Option<&ContentType>,
) -> Result<CosePayloadKind, VaultError> {
    match content_type {
        Some(ContentType::Text(t)) if t == CONTENT_TYPE_PADDED_UTF8 => {
            Ok(CosePayloadKind::PaddedUtf8)
        }
        Some(ContentType::Text(t))
            if t == CONTENT_TYPE_BITWARDEN_LEGACY_KEY || t == CONTENT_TYPE_SPKI_PUBLIC_KEY =>
        {
            Ok(CosePayloadKind::RawBytes)
        }
        Some(ContentType::Assigned(CoapContentFormat::CoseKey)) => Ok(CosePayloadKind::CoseKey),
        Some(ContentType::Assigned(
            CoapContentFormat::OctetStream | CoapContentFormat::Pkcs8 | CoapContentFormat::Cbor,
        )) => Ok(CosePayloadKind::RawBytes),
        _ => Err(VaultError::Crypto(
            "missing or unsupported COSE protected content_type".into(),
        )),
    }
}

fn verify_cose_kid(msg: &CoseEncrypt0, expected_kid: &[u8; KEY_ID_LEN]) -> Result<(), VaultError> {
    if msg.protected.header.key_id == expected_kid.as_slice() {
        Ok(())
    } else {
        Err(VaultError::Crypto("COSE key_id mismatch".into()))
    }
}

fn decrypt_cose_message_body(
    msg: &CoseEncrypt0,
    header_alg: &CoseAlgorithm,
    key: &SymmetricKey,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let iv = msg.unprotected.iv.as_slice();
    match (&key.inner, header_alg) {
        (
            SymmetricKeyInner::Aes256Gcm { key_id, enc },
            CoseAlgorithm::Assigned(iana::Algorithm::A256GCM),
        ) => {
            verify_cose_kid(msg, key_id)?;
            let nonce: [u8; 12] = iv
                .try_into()
                .map_err(|_| VaultError::Crypto("A256GCM requires 12-byte COSE IV".into()))?;
            msg.decrypt_ciphertext(
                &[],
                || VaultError::Crypto("missing CoseEncrypt0 ciphertext".into()),
                |ct, aad| {
                    Aes256Gcm::new(enc.into())
                        .decrypt(&AesGcmNonce::from(nonce), Payload { msg: ct, aad })
                        .map_err(|_| VaultError::Crypto("A256GCM authentication failed".into()))
                },
            )
            .map(Zeroizing::new)
        }
        (
            SymmetricKeyInner::XChaCha20Poly1305 { key_id, enc },
            CoseAlgorithm::PrivateUse(COSE_ALG_XCHACHA20_POLY1305),
        ) => {
            verify_cose_kid(msg, key_id)?;
            let nonce: [u8; 24] = iv.try_into().map_err(|_| {
                VaultError::Crypto("XChaCha20-Poly1305 requires 24-byte COSE IV".into())
            })?;
            msg.decrypt_ciphertext(
                &[],
                || VaultError::Crypto("missing CoseEncrypt0 ciphertext".into()),
                |ct, aad| {
                    XChaCha20Poly1305::new(enc.into())
                        .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
                        .map_err(|_| {
                            VaultError::Crypto("XChaCha20-Poly1305 authentication failed".into())
                        })
                },
            )
            .map(Zeroizing::new)
        }
        (
            SymmetricKeyInner::XAes256Gcm { key_id, enc },
            CoseAlgorithm::PrivateUse(COSE_ALG_XAES_256_GCM),
        ) => {
            verify_cose_kid(msg, key_id)?;
            let nonce: &[u8; 24] = iv
                .try_into()
                .map_err(|_| VaultError::Crypto("XAES-256-GCM requires 24-byte COSE IV".into()))?;
            let mut out = Zeroizing::new(Vec::new());
            msg.decrypt_ciphertext(
                &[],
                || VaultError::Crypto("missing CoseEncrypt0 ciphertext".into()),
                |ct, aad| {
                    out = xaes_256_gcm_decrypt(enc, nonce, ct, aad)?;
                    Ok(Vec::new())
                },
            )?;
            Ok(out)
        }
        (
            SymmetricKeyInner::Aes256CbcHmac { enc, mac },
            CoseAlgorithm::PrivateUse(COSE_ALG_AES256_CBC_HMAC_SHA256_AEAD),
        ) => {
            let mut comp = Zeroizing::new([0_u8; 64]);
            comp[..32].copy_from_slice(enc);
            comp[32..].copy_from_slice(mac);
            verify_cose_kid(msg, &rfc9679_symmetric_key_id(&*comp))?;
            let nonce: &[u8; 16] = iv.try_into().map_err(|_| {
                VaultError::Crypto("AES-256-CBC-HMAC-AEAD requires 16-byte COSE IV".into())
            })?;
            let mut out = Zeroizing::new(Vec::new());
            msg.decrypt_ciphertext(
                &[],
                || VaultError::Crypto("missing CoseEncrypt0 ciphertext".into()),
                |ct, aad| {
                    out = aes256_cbc_hmac_aead_decrypt(enc, mac, nonce, ct, aad)?;
                    Ok(Vec::new())
                },
            )?;
            Ok(out)
        }
        _ => Err(VaultError::Crypto(
            "COSE algorithm does not match symmetric key type".into(),
        )),
    }
}

fn decrypt_cose_type7_inner(
    b64_payload: &str,
    key: &SymmetricKey,
) -> Result<(Zeroizing<Vec<u8>>, CosePayloadKind), VaultError> {
    if b64_payload.contains('|') {
        return Err(VaultError::Crypto(
            "type 7 COSE cipher string must not contain '|'".into(),
        ));
    }
    let raw_cose = B64
        .decode(b64_payload)
        .map_err(|_| VaultError::Crypto("invalid base64 in type 7 cipher string".into()))?;
    let msg = CoseEncrypt0::from_slice(&raw_cose)
        .map_err(|_| VaultError::Crypto("invalid CoseEncrypt0 CBOR".into()))?;

    let header_alg = msg
        .protected
        .header
        .alg
        .as_ref()
        .ok_or_else(|| VaultError::Crypto("missing COSE protected alg".into()))?;
    let payload_kind = classify_cose_content_type(msg.protected.header.content_type.as_ref())?;
    let raw_plain = decrypt_cose_message_body(&msg, header_alg, key)?;

    if payload_kind == CosePayloadKind::PaddedUtf8 {
        let unpadded = unpad_bytes(&raw_plain)?.to_vec();
        Ok((Zeroizing::new(unpadded), payload_kind))
    } else {
        Ok((raw_plain, payload_kind))
    }
}

fn has_non_empty_two_factor_providers(val: &serde_json::Value) -> bool {
    for key in [
        "TwoFactorProviders",
        "twoFactorProviders",
        "TwoFactorProviders2",
        "twoFactorProviders2",
    ] {
        match val.get(key) {
            Some(serde_json::Value::Array(arr)) if !arr.is_empty() => return true,
            Some(serde_json::Value::Object(map)) if !map.is_empty() => return true,
            _ => {}
        }
    }
    false
}

fn extract_json_str<'a>(val: &'a serde_json::Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| {
        val.get(*k)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
    })
}

const CODE_TWO_FACTOR_PROVIDER_PRIORITY: &[&str] = &["0", "1", "3", "2", "6"];
const NON_CODE_TWO_FACTOR_PROVIDERS: &[&str] = &["4", "5", "7"];

fn collect_two_factor_provider_ids(val: &serde_json::Value) -> Vec<String> {
    let mut ids = Vec::new();
    for key in ["TwoFactorProviders", "twoFactorProviders"] {
        if let Some(serde_json::Value::Array(arr)) = val.get(key) {
            for entry in arr {
                let candidate = match entry {
                    serde_json::Value::String(s) => Some(s.trim().to_owned()),
                    serde_json::Value::Number(n) => n.as_u64().map(|u| u.to_string()),
                    _ => None,
                };
                if let Some(id) = candidate.filter(|s| !s.is_empty())
                    && !ids.contains(&id)
                {
                    ids.push(id);
                }
            }
        }
    }
    for key in ["TwoFactorProviders2", "twoFactorProviders2"] {
        if let Some(serde_json::Value::Object(map)) = val.get(key) {
            for raw_id in map.keys() {
                let trimmed = raw_id.trim();
                if !trimmed.is_empty() && !ids.iter().any(|existing| existing == trimmed) {
                    ids.push(trimmed.to_owned());
                }
            }
        }
    }
    ids
}

pub fn select_two_factor_provider(body_text: &str) -> String {
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body_text) else {
        return "0".into();
    };
    let available = collect_two_factor_provider_ids(&parsed);
    for preferred in CODE_TWO_FACTOR_PROVIDER_PRIORITY {
        if available.iter().any(|id| id == preferred) {
            return (*preferred).to_owned();
        }
    }
    if let Some(other_code_id) = available.into_iter().find(|id| {
        id.bytes().all(|b| b.is_ascii_digit())
            && !NON_CODE_TWO_FACTOR_PROVIDERS.contains(&id.as_str())
    }) {
        return other_code_id;
    }
    "0".into()
}

pub fn parse_token_error_response(
    status: u16,
    body_text: &str,
    had_two_factor_code: bool,
) -> VaultError {
    if status == 429 {
        return VaultError::RateLimited("HTTP 429 Too Many Requests".into());
    }

    let parsed = serde_json::from_str::<serde_json::Value>(body_text).ok();
    let err_code = parsed
        .as_ref()
        .and_then(|v| extract_json_str(v, &["error", "Error"]))
        .unwrap_or("");
    let err_desc = parsed
        .as_ref()
        .and_then(|v| extract_json_str(v, &["error_description", "errorDescription"]))
        .unwrap_or("");
    let model_msg = parsed
        .as_ref()
        .and_then(|v| {
            v.get("ErrorModel")
                .or_else(|| v.get("errorModel"))
                .and_then(|em| extract_json_str(em, &["Message", "message"]))
        })
        .unwrap_or("");
    let top_msg = parsed
        .as_ref()
        .and_then(|v| extract_json_str(v, &["message", "Message"]))
        .unwrap_or("");

    let has_tfa = parsed.as_ref().map_or_else(
        || body_text.contains("TwoFactorProviders"),
        has_non_empty_two_factor_providers,
    );
    if has_tfa && !had_two_factor_code {
        return VaultError::TwoFactorRequired;
    }

    let detail = [model_msg, err_desc, top_msg, err_code]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or("authentication rejected");
    let combined_lower =
        format!("{err_code} {err_desc} {model_msg} {top_msg}").to_ascii_lowercase();

    if combined_lower.contains("too many requests")
        || combined_lower.contains("rate limit")
        || combined_lower.contains("ratelimit")
    {
        return VaultError::RateLimited(detail.to_owned());
    }

    if err_code.eq_ignore_ascii_case("version_header_missing")
        || err_code.eq_ignore_ascii_case("invalid_client_version")
        || err_desc.eq_ignore_ascii_case("version_header_missing")
        || err_desc.eq_ignore_ascii_case("invalid_client_version")
        || combined_lower.contains("version_header_missing")
        || combined_lower.contains("invalid_client_version")
        || combined_lower.contains("bitwarden-client-version")
        || combined_lower.contains("client version")
        || combined_lower.contains("update your app")
    {
        return VaultError::ClientVersionRejected(detail.to_owned());
    }

    if err_code.eq_ignore_ascii_case("device_error")
        || err_desc.eq_ignore_ascii_case("device_error")
        || combined_lower.contains("device_error")
        || combined_lower.contains("new device verification")
        || combined_lower.contains("new_device_verification")
        || combined_lower.contains("device verification")
        || combined_lower.contains("verify your email")
    {
        return VaultError::DeviceVerificationRequired(detail.to_owned());
    }

    if had_two_factor_code
        && (has_tfa
            || combined_lower.contains("invalid token")
            || combined_lower.contains("two factor")
            || combined_lower.contains("two-factor")
            || combined_lower.contains("verification code"))
    {
        return VaultError::Unauthorized("invalid two-factor authentication code".into());
    }

    if err_desc.eq_ignore_ascii_case("invalid_username_or_password")
        || combined_lower.contains("invalid_username_or_password")
        || combined_lower.contains("username or password is incorrect")
        || (err_code.eq_ignore_ascii_case("invalid_grant")
            && err_desc.is_empty()
            && model_msg.is_empty()
            && top_msg.is_empty())
    {
        return VaultError::Unauthorized("invalid email or master password".into());
    }

    VaultError::Unauthorized(detail.to_owned())
}

/// Bitwarden URI match mode configured on a Login URI entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UriMatchMode {
    #[default]
    Default,
    Host,
    StartsWith,
    Exact,
    Regex,
    Never,
}

impl UriMatchMode {
    pub const fn from_code(code: Option<u8>) -> Self {
        match code {
            None | Some(0) => Self::Default,
            Some(1) => Self::Host,
            Some(2) => Self::StartsWith,
            Some(3) => Self::Exact,
            Some(4) => Self::Regex,
            Some(_) => Self::Never,
        }
    }
}

/// Sanitized web URI attached to a decrypted Bitwarden Login item.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize)]
pub struct VaultLoginUri {
    pub raw_url: String,
    #[zeroize(skip)]
    pub origin: WebOrigin,
    #[zeroize(skip)]
    pub match_mode: UriMatchMode,
}

/// Decrypted Bitwarden folder entry.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VaultFolder {
    pub id: String,
    pub name: String,
}

/// Decrypted in-memory Bitwarden Login item.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VaultLoginItem {
    pub cipher_id: String,
    pub name: String,
    pub folder_id: Option<String>,
    pub folder_name: Option<String>,
    pub organization_id: Option<String>,
    pub uris: Vec<VaultLoginUri>,
    pub username: Option<SecretString>,
    pub password: Option<SecretString>,
    pub totp_seed: Option<SecretString>,
}

/// Input payload for creating or updating a Bitwarden Login item.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct LoginCipherInput {
    pub name: String,
    pub folder_id: Option<String>,
    pub username: Option<SecretString>,
    pub password: Option<SecretString>,
    pub totp: Option<SecretString>,
    pub uris: Vec<String>,
}

impl fmt::Debug for LoginCipherInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginCipherInput")
            .field("name", &self.name)
            .field("folder_id", &self.folder_id)
            .field("has_username", &self.username.is_some())
            .field("has_password", &self.password.is_some())
            .field("has_totp", &self.totp.is_some())
            .field("uri_count", &self.uris.len())
            .finish()
    }
}

/// Thread-transferable snapshot of active session keys and tokens for background API requests.
#[derive(Clone)]
pub struct VaultSessionContext {
    pub server_url: String,
    pub email: String,
    pub access_token: SecretString,
    pub user_key: SymmetricKey,
    pub org_keys: HashMap<String, SymmetricKey>,
    pub folder_names: HashMap<String, String>,
    pub resume: Option<VaultSessionResumeMaterial>,
}

impl Zeroize for VaultSessionContext {
    fn zeroize(&mut self) {
        self.server_url.zeroize();
        self.email.zeroize();
        self.access_token.zeroize();
        self.user_key.zeroize();
        for (mut k, mut v) in self.org_keys.drain() {
            k.zeroize();
            v.zeroize();
        }
        for (mut k, mut v) in self.folder_names.drain() {
            k.zeroize();
            v.zeroize();
        }
        self.resume = None;
    }
}

impl Drop for VaultSessionContext {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for VaultSessionContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSessionContext")
            .field("server_url", &self.server_url)
            .field("email", &self.email)
            .field("org_key_count", &self.org_keys.len())
            .field("has_resume", &self.resume.is_some())
            .finish_non_exhaustive()
    }
}

/// Result of a single Login cipher create or update operation.
pub struct VaultCipherMutation {
    pub item: VaultLoginItem,
    pub raw_cipher: serde_json::Value,
}

impl Zeroize for VaultCipherMutation {
    fn zeroize(&mut self) {
        self.item.zeroize();
        zeroize_json_value(&mut self.raw_cipher);
    }
}

impl Drop for VaultCipherMutation {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for VaultCipherMutation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultCipherMutation")
            .field("item", &self.item)
            .finish_non_exhaustive()
    }
}

/// Full decrypted vault snapshot returned by manual resync.
pub struct VaultSyncSnapshot {
    pub org_keys: HashMap<String, SymmetricKey>,
    pub folders: Vec<VaultFolder>,
    pub items: Vec<VaultLoginItem>,
    pub raw_ciphers: HashMap<String, serde_json::Value>,
}

impl Zeroize for VaultSyncSnapshot {
    fn zeroize(&mut self) {
        for (mut k, mut v) in self.org_keys.drain() {
            k.zeroize();
            v.zeroize();
        }
        self.folders.zeroize();
        self.items.zeroize();
        for (mut k, mut v) in self.raw_ciphers.drain() {
            k.zeroize();
            zeroize_json_value(&mut v);
        }
    }
}

impl Drop for VaultSyncSnapshot {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Outcome of an authenticated Bitwarden API request that may have refreshed tokens on HTTP 401.
pub struct VaultApiOutcome<T> {
    pub result: Result<T, VaultError>,
    pub updated_access_token: Option<SecretString>,
    pub updated_resume: Option<VaultSessionResumeMaterial>,
}

fn zeroize_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
            }
            arr.clear();
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
            map.clear();
        }
        _ => {}
    }
}

fn current_rfc3339_utc_timestamp() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();
    let days = i64::try_from(total_secs / 86_400).unwrap_or(0);
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z.rem_euclid(146_097)).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

impl fmt::Debug for VaultLoginItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultLoginItem")
            .field("cipher_id", &self.cipher_id)
            .field("name", &self.name)
            .field("folder_name", &self.folder_name)
            .field("uri_count", &self.uris.len())
            .field("has_username", &self.username.is_some())
            .field("has_password", &self.password.is_some())
            .field("has_totp", &self.totp_seed.is_some())
            .finish_non_exhaustive()
    }
}

impl VaultLoginItem {
    pub fn generate_totp_at(
        &self,
        unix_timestamp_secs: u64,
    ) -> Result<Option<TotpCode>, TotpError> {
        let Some(seed) = &self.totp_seed else {
            return Ok(None);
        };
        let generator = TotpGenerator::parse(seed.expose_secret())?;
        Ok(Some(generator.generate_at(unix_timestamp_secs)))
    }

    pub fn generate_totp_now(&self) -> Result<Option<TotpCode>, TotpError> {
        let Some(seed) = &self.totp_seed else {
            return Ok(None);
        };
        let generator = TotpGenerator::parse(seed.expose_secret())?;
        Ok(Some(generator.generate_now()?))
    }
}

/// Strength tier of an origin/domain match (ordered strongest to weakest).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum OriginMatchKind {
    ExactOrigin,
    SameHost,
    RegistrableDomain,
}

impl OriginMatchKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExactOrigin => "exact_origin",
            Self::SameHost => "same_host",
            Self::RegistrableDomain => "registrable_domain",
        }
    }
}

/// Non-secret login candidate metadata returned to MCP clients.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpLoginCandidateSummary {
    pub cipher_id: String,
    pub name: String,
    pub username: Option<String>,
    pub folder_name: String,
    pub has_password: bool,
    pub has_totp: bool,
    pub match_kind: String,
    pub preferred_folder_matched: bool,
}

/// Returns true only when `item` belongs to a non-empty folder listed in `allowed_folders`.
pub fn is_item_allowed_for_mcp(item: &VaultLoginItem, allowed_folders: &[String]) -> bool {
    let Some(folder) = item
        .folder_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };
    allowed_folders
        .iter()
        .map(|entry| entry.trim())
        .filter(|entry| !entry.is_empty())
        .any(|allowed| allowed == folder)
}

/// Matched login item candidate ranked for a specific tab URL and Workspace folder preference.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchedVaultItem<'a> {
    pub item: &'a VaultLoginItem,
    pub match_kind: OriginMatchKind,
    pub preferred_folder_matched: bool,
}

/// Response from `POST /identity/accounts/prelogin`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PreloginResponse {
    #[serde(default, alias = "Kdf")]
    pub kdf: Option<u8>,
    #[serde(
        default,
        rename = "kdfIterations",
        alias = "KdfIterations",
        alias = "kdf_iterations"
    )]
    pub kdf_iterations: Option<u32>,
    #[serde(
        default,
        rename = "kdfMemory",
        alias = "KdfMemory",
        alias = "kdf_memory"
    )]
    pub kdf_memory: Option<u32>,
    #[serde(
        default,
        rename = "kdfParallelism",
        alias = "KdfParallelism",
        alias = "kdf_parallelism"
    )]
    pub kdf_parallelism: Option<u32>,
}

/// Deserialized subset of `POST /identity/connect/token`.
#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default, alias = "Kdf")]
    pub kdf: Option<u8>,
    #[serde(
        default,
        rename = "kdfIterations",
        alias = "KdfIterations",
        alias = "kdf_iterations"
    )]
    pub kdf_iterations: Option<u32>,
    #[serde(
        default,
        rename = "kdfMemory",
        alias = "KdfMemory",
        alias = "kdf_memory"
    )]
    pub kdf_memory: Option<u32>,
    #[serde(
        default,
        rename = "kdfParallelism",
        alias = "KdfParallelism",
        alias = "kdf_parallelism"
    )]
    pub kdf_parallelism: Option<u32>,
    #[serde(default, alias = "Key")]
    pub key: Option<String>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("kdf", &self.kdf)
            .finish_non_exhaustive()
    }
}

/// Deserialized Bitwarden / Vaultwarden `GET /api/sync` response.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPayload {
    #[serde(alias = "Profile")]
    pub profile: SyncProfile,
    #[serde(default, alias = "Folders")]
    pub folders: Vec<SyncFolder>,
    #[serde(default, alias = "Ciphers")]
    pub ciphers: Vec<SyncCipher>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPublicKeyEncryptionKeyPair {
    #[serde(default, alias = "WrappedPrivateKey")]
    pub wrapped_private_key: Option<String>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncAccountKeys {
    #[serde(
        default,
        alias = "EncryptedPrivateKey",
        skip_serializing_if = "Option::is_none"
    )]
    pub encrypted_private_key: Option<String>,
    #[serde(default, alias = "PublicKeyEncryptionKeyPair")]
    pub public_key_encryption_key_pair: Option<SyncPublicKeyEncryptionKeyPair>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncProfile {
    #[serde(default, alias = "Id")]
    pub id: Option<String>,
    #[serde(alias = "Email")]
    pub email: String,
    #[serde(default, alias = "Key")]
    pub key: Option<String>,
    #[serde(default, alias = "PrivateKey")]
    pub private_key: Option<String>,
    #[serde(default, alias = "AccountKeys")]
    pub account_keys: Option<SyncAccountKeys>,
    #[serde(default, alias = "Organizations")]
    pub organizations: Vec<SyncOrganization>,
    #[serde(default, alias = "Kdf")]
    pub kdf: Option<u8>,
    #[serde(default, alias = "KdfIterations")]
    pub kdf_iterations: Option<u32>,
    #[serde(default, alias = "KdfMemory")]
    pub kdf_memory: Option<u32>,
    #[serde(default, alias = "KdfParallelism")]
    pub kdf_parallelism: Option<u32>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncOrganization {
    #[serde(alias = "Id")]
    pub id: String,
    #[serde(default, alias = "Key")]
    pub key: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncFolder {
    #[serde(alias = "Id")]
    pub id: String,
    #[serde(default, alias = "Name")]
    pub name: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncCipher {
    #[serde(alias = "Id")]
    pub id: String,
    #[serde(rename = "type", alias = "Type")]
    pub cipher_type: u8,
    #[serde(default, alias = "FolderId")]
    pub folder_id: Option<String>,
    #[serde(default, alias = "Name")]
    pub name: Option<String>,
    #[serde(default, alias = "Key")]
    pub key: Option<String>,
    #[serde(default, alias = "OrganizationId")]
    pub organization_id: Option<String>,
    #[serde(default, alias = "DeletedDate")]
    pub deleted_date: Option<String>,
    #[serde(default, alias = "Login")]
    pub login: Option<SyncLogin>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncLogin {
    #[serde(default, alias = "Username")]
    pub username: Option<String>,
    #[serde(default, alias = "Password")]
    pub password: Option<String>,
    #[serde(default, alias = "Totp")]
    pub totp: Option<String>,
    #[serde(default, alias = "Uris")]
    pub uris: Option<Vec<SyncUri>>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncUri {
    #[serde(default, alias = "Uri")]
    pub uri: Option<String>,
    #[serde(default, rename = "match", alias = "Match")]
    pub match_mode: Option<u8>,
}

pub fn derive_master_key(
    password: &str,
    email: &str,
    kdf: KdfConfig,
) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if password.is_empty() {
        return Err(VaultError::InvalidInput(
            "master password cannot be empty".into(),
        ));
    }
    let email_lower = email.trim().to_lowercase();
    if email_lower.is_empty() {
        return Err(VaultError::InvalidInput("email cannot be empty".into()));
    }

    let mut key = Zeroizing::new([0_u8; 32]);
    match kdf {
        KdfConfig::Pbkdf2Sha256 { iterations } => {
            if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
                return Err(VaultError::UnsupportedKdf(
                    "invalid PBKDF2 iteration count".into(),
                ));
            }
            pbkdf2::pbkdf2_hmac::<Sha256>(
                password.as_bytes(),
                email_lower.as_bytes(),
                iterations,
                &mut *key,
            );
        }
        KdfConfig::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => {
            if iterations == 0
                || iterations > MAX_ARGON2_ITERATIONS
                || memory_mib == 0
                || memory_mib > MAX_ARGON2_MEMORY_MIB
                || parallelism == 0
                || parallelism > MAX_ARGON2_PARALLELISM
            {
                return Err(VaultError::UnsupportedKdf(
                    "invalid Argon2id parameter bounds".into(),
                ));
            }
            let salt = Sha256::digest(email_lower.as_bytes());
            let m_cost = memory_mib
                .checked_mul(1024)
                .ok_or_else(|| VaultError::UnsupportedKdf("Argon2id memory overflow".into()))?;
            let params = Params::new(m_cost, iterations, parallelism, Some(32))
                .map_err(|e| VaultError::UnsupportedKdf(format!("Argon2id params: {e}")))?;
            let argon2 = Argon2::new(ArgonAlgorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(password.as_bytes(), &salt, &mut *key)
                .map_err(|e| VaultError::Crypto(format!("Argon2id derivation failed: {e}")))?;
        }
    }
    Ok(key)
}

pub fn derive_master_password_hash(
    master_key: &[u8; 32],
    master_password: &str,
) -> Zeroizing<String> {
    let mut hash_bytes = Zeroizing::new([0_u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(master_key, master_password.as_bytes(), 1, &mut *hash_bytes);
    Zeroizing::new(B64.encode(*hash_bytes))
}

pub fn stretch_master_key(master_key: &[u8; 32]) -> SymmetricKey {
    let hk = Hkdf::<Sha256>::from_prk(master_key).expect("32-byte PRK is valid for HKDF-SHA256");
    let mut enc = Zeroizing::new([0_u8; 32]);
    let mut mac = Zeroizing::new([0_u8; 32]);
    hk.expand(b"enc", &mut *enc)
        .expect("32-byte HKDF output is valid");
    hk.expand(b"mac", &mut *mac)
        .expect("32-byte HKDF output is valid");
    SymmetricKey::aes256_cbc_hmac(*enc, *mac)
}

pub fn decrypt_cipher_string(
    cipher_str: &str,
    key: &SymmetricKey,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let (kind, rest) = cipher_str
        .split_once('.')
        .ok_or_else(|| VaultError::Crypto("malformed cipher string".into()))?;
    if kind == "7" {
        let (plain, _) = decrypt_cose_type7_inner(rest, key)?;
        return Ok(plain);
    }
    let parts: Vec<&str> = rest.split('|').collect();
    match (kind, &key.inner) {
        ("2", SymmetricKeyInner::Aes256CbcHmac { enc, mac: mac_key }) => {
            if parts.len() != 3 {
                return Err(VaultError::Crypto(
                    "type 2 cipher string requires iv|ct|mac".into(),
                ));
            }
            let iv = B64
                .decode(parts[0])
                .map_err(|_| VaultError::Crypto("invalid base64 IV".into()))?;
            let ct = B64
                .decode(parts[1])
                .map_err(|_| VaultError::Crypto("invalid base64 ciphertext".into()))?;
            let expected_mac = B64
                .decode(parts[2])
                .map_err(|_| VaultError::Crypto("invalid base64 MAC".into()))?;

            let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(mac_key)
                .map_err(|_| VaultError::Crypto("HMAC key init failed".into()))?;
            mac.update(&iv);
            mac.update(&ct);
            mac.verify_slice(&expected_mac)
                .map_err(|_| VaultError::Crypto("HMAC verification failed".into()))?;

            aes_cbc_decrypt(enc, &iv, &ct)
        }
        ("0", SymmetricKeyInner::Aes256Cbc { enc }) => {
            if parts.len() != 2 {
                return Err(VaultError::Crypto(
                    "type 0 cipher string requires iv|ct".into(),
                ));
            }
            let iv = B64
                .decode(parts[0])
                .map_err(|_| VaultError::Crypto("invalid base64 IV".into()))?;
            let ct = B64
                .decode(parts[1])
                .map_err(|_| VaultError::Crypto("invalid base64 ciphertext".into()))?;
            aes_cbc_decrypt(enc, &iv, &ct)
        }
        (other, _) => Err(VaultError::Crypto(format!(
            "unsupported symmetric cipher type: {other}"
        ))),
    }
}

pub fn decrypt_symmetric_key_cipher_string(
    cipher_str: &str,
    wrapping_key: &SymmetricKey,
) -> Result<SymmetricKey, VaultError> {
    if let Some(("7", rest)) = cipher_str.split_once('.') {
        let (plain, kind) = decrypt_cose_type7_inner(rest, wrapping_key)?;
        return match kind {
            CosePayloadKind::CoseKey => SymmetricKey::from_cose_bytes(&plain),
            CosePayloadKind::RawBytes | CosePayloadKind::PaddedUtf8 => {
                SymmetricKey::from_bytes(&plain)
            }
        };
    }
    let raw = decrypt_cipher_string(cipher_str, wrapping_key)?;
    SymmetricKey::from_bytes(&raw)
}

fn aes_cbc_decrypt(
    enc_key: &[u8; 32],
    iv: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let iv_arr: &[u8; 16] = iv
        .try_into()
        .map_err(|_| VaultError::Crypto("IV must be 16 bytes".into()))?;
    let decryptor = Decryptor::<Aes256>::new(enc_key.into(), iv_arr.into());
    let plain = decryptor
        .decrypt_padded_vec::<Pkcs7>(ct)
        .map_err(|_| VaultError::Crypto("AES-CBC decryption failed".into()))?;
    Ok(Zeroizing::new(plain))
}

pub fn encrypt_type2(
    plaintext: &[u8],
    iv: &[u8; 16],
    key: &SymmetricKey,
) -> Result<String, VaultError> {
    let SymmetricKeyInner::Aes256CbcHmac { enc, mac: mac_key } = &key.inner else {
        return Err(VaultError::Crypto(
            "AES-256-CBC-HMAC key required for type 2 encryption".into(),
        ));
    };
    let encryptor = Encryptor::<Aes256>::new(enc.into(), iv.into());
    let ct = encryptor.encrypt_padded_vec::<Pkcs7>(plaintext);
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(mac_key)
        .map_err(|_| VaultError::Crypto("HMAC key init failed".into()))?;
    mac.update(iv);
    mac.update(&ct);
    let tag = mac.finalize().into_bytes();
    Ok(format!(
        "2.{}|{}|{}",
        B64.encode(iv),
        B64.encode(&ct),
        B64.encode(tag)
    ))
}

pub fn decrypt_rsa_cipher_string(
    cipher_str: &str,
    private_key: &PrivateKey,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let (kind, rest) = cipher_str
        .split_once('.')
        .ok_or_else(|| VaultError::Crypto("malformed RSA cipher string".into()))?;
    let ct_b64 = rest.split('|').next().unwrap_or_default();
    let ct = B64
        .decode(ct_b64)
        .map_err(|_| VaultError::Crypto("invalid base64 RSA ciphertext".into()))?;
    let plain = match kind {
        "4" | "6" => private_key
            .decrypt(Oaep::<Sha1>::new(), &ct)
            .map_err(|_| VaultError::Crypto("RSA-OAEP-SHA1 decryption failed".into()))?,
        "3" | "5" => private_key
            .decrypt(Oaep::<Sha256>::new(), &ct)
            .map_err(|_| VaultError::Crypto("RSA-OAEP-SHA256 decryption failed".into()))?,
        other => {
            return Err(VaultError::Crypto(format!(
                "unsupported RSA cipher type: {other}"
            )));
        }
    };
    Ok(Zeroizing::new(plain))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecryptionMode {
    BestEffort,
    VerifyResume,
}

impl DecryptionMode {
    fn optional_text(
        self,
        encrypted: Option<&str>,
        key: &SymmetricKey,
    ) -> Result<Option<SecretString>, VaultError> {
        let Some(enc) = encrypted.filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        let raw = match decrypt_cipher_string(enc, key) {
            Ok(raw) => raw,
            Err(_) if self == Self::BestEffort => return Ok(None),
            Err(_) => {
                return Err(VaultError::Crypto(
                    "resume field verification failed".into(),
                ));
            }
        };
        let text = std::str::from_utf8(&raw).ok().filter(|s| !s.is_empty());
        Ok(text.map(SecretString::new))
    }
}

fn profile_private_keys(profile: &SyncProfile) -> impl Iterator<Item = &str> {
    let account = profile.account_keys.as_ref();
    let wrapped = account
        .and_then(|ak| ak.public_key_encryption_key_pair.as_ref())
        .and_then(|kp| kp.wrapped_private_key.as_deref());
    [
        profile.private_key.as_deref(),
        wrapped,
        account.and_then(|ak| ak.encrypted_private_key.as_deref()),
    ]
    .into_iter()
    .flatten()
    .map(str::trim)
    .filter(|s| !s.is_empty())
}

fn decrypt_org_keys(
    profile: &SyncProfile,
    user_key: &SymmetricKey,
) -> HashMap<String, SymmetricKey> {
    let mut map = HashMap::new();
    let Some(enc_priv) = profile_private_keys(profile).next() else {
        return map;
    };
    if profile.organizations.is_empty() {
        return map;
    }
    let Ok(priv_der) = decrypt_cipher_string(enc_priv, user_key) else {
        return map;
    };
    let Ok(private_key) = PrivateKey::from_pkcs8_der(&priv_der) else {
        return map;
    };
    for org in &profile.organizations {
        let Some(enc_org_key) = org.key.as_deref() else {
            continue;
        };
        if let Ok(raw) = decrypt_rsa_cipher_string(enc_org_key, &private_key)
            && let Ok(sym) = SymmetricKey::from_bytes(&raw)
        {
            map.insert(org.id.clone(), sym);
        }
    }
    map
}

fn decrypt_folder_names(
    folders: &[SyncFolder],
    user_key: &SymmetricKey,
    mode: DecryptionMode,
) -> Result<HashMap<String, String>, VaultError> {
    let mut map = HashMap::new();
    for folder in folders {
        let id = folder.id.trim();
        if let Some(name) = mode.optional_text(folder.name.as_deref(), user_key)? {
            let trimmed = name.expose_secret().trim();
            if !id.is_empty() && !trimmed.is_empty() {
                map.insert(id.to_owned(), trimmed.to_owned());
            }
        }
    }
    Ok(map)
}

fn decrypt_single_login_cipher(
    cipher: &SyncCipher,
    user_key: &SymmetricKey,
    org_keys: &HashMap<String, SymmetricKey>,
    folder_names: &HashMap<String, String>,
    mode: DecryptionMode,
) -> Option<VaultLoginItem> {
    let cipher_id = cipher.id.trim();
    if cipher_id.is_empty() {
        return None;
    }
    let base_key = match cipher.organization_id.as_deref() {
        Some(org_id) => org_keys.get(org_id)?,
        None => user_key,
    };

    let per_cipher_key = match cipher.key.as_deref() {
        Some(enc_k) => Some(decrypt_symmetric_key_cipher_string(enc_k, base_key).ok()?),
        None => None,
    };
    let active_key = per_cipher_key.as_ref().unwrap_or(base_key);

    let enc_name = cipher.name.as_deref()?;
    let name_bytes = decrypt_cipher_string(enc_name, active_key).ok()?;
    let name = std::str::from_utf8(&name_bytes).ok()?.trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let folder_id = cipher
        .folder_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let folder_name = folder_id
        .as_deref()
        .and_then(|fid| folder_names.get(fid).cloned());

    let (username, password, totp_seed, uris) = match &cipher.login {
        Some(login) => {
            let user = mode
                .optional_text(login.username.as_deref(), active_key)
                .ok()?;
            let pw = mode
                .optional_text(login.password.as_deref(), active_key)
                .ok()?;
            let totp = mode.optional_text(login.totp.as_deref(), active_key).ok()?;
            let mut clean_uris = Vec::new();
            if let Some(raw_uris) = &login.uris {
                for entry in raw_uris {
                    let Some(uri) = mode.optional_text(entry.uri.as_deref(), active_key).ok()?
                    else {
                        continue;
                    };
                    if let Ok(sanitized_url) = sanitize_vault_login_uri(uri.expose_secret())
                        && let Some(origin) = WebOrigin::from_url_str(&sanitized_url)
                    {
                        clean_uris.push(VaultLoginUri {
                            raw_url: sanitized_url,
                            origin,
                            match_mode: UriMatchMode::from_code(entry.match_mode),
                        });
                    }
                }
            }
            (user, pw, totp, clean_uris)
        }
        None => (None, None, None, Vec::new()),
    };

    Some(VaultLoginItem {
        cipher_id: cipher_id.to_owned(),
        name,
        folder_id,
        folder_name,
        organization_id: cipher.organization_id.clone(),
        uris,
        username,
        password,
        totp_seed,
    })
}

fn resolve_effective_kdf(
    prelogin_kdf: KdfConfig,
    token: &TokenResponse,
    profile: &SyncProfile,
) -> Result<KdfConfig, VaultError> {
    if token.kdf.is_some() {
        KdfConfig::from_params(
            token.kdf,
            token.kdf_iterations,
            token.kdf_memory,
            token.kdf_parallelism,
        )
    } else if profile.kdf.is_some() {
        KdfConfig::from_params(
            profile.kdf,
            profile.kdf_iterations,
            profile.kdf_memory,
            profile.kdf_parallelism,
        )
    } else {
        Ok(prelogin_kdf)
    }
}

pub fn decrypt_sync_payload_with_master_key(
    payload: &SyncPayload,
    fallback_key: Option<&str>,
    master_key: &[u8; 32],
) -> Result<Vec<VaultLoginItem>, VaultError> {
    let (user_key, _) = unlock_user_key(payload, fallback_key, master_key)?;
    decrypt_with_user_key(payload, &user_key, DecryptionMode::BestEffort)
}

fn unlock_user_key<'a>(
    payload: &'a SyncPayload,
    fallback_key: Option<&'a str>,
    master_key: &[u8; 32],
) -> Result<(SymmetricKey, &'a str), VaultError> {
    let stretched = stretch_master_key(master_key);
    let encrypted_user_key = payload
        .profile
        .key
        .as_deref()
        .or(fallback_key)
        .ok_or_else(|| VaultError::Crypto("missing user symmetric key in sync profile".into()))?;
    decrypt_symmetric_key_cipher_string(encrypted_user_key, &stretched)
        .map(|key| (key, encrypted_user_key))
        .map_err(|_| {
            VaultError::Unauthorized("invalid master password or corrupted user key".into())
        })
}

fn sorted_vault_folders(folder_names: &HashMap<String, String>) -> Vec<VaultFolder> {
    let mut folders: Vec<VaultFolder> = folder_names
        .iter()
        .map(|(id, name)| VaultFolder {
            id: id.clone(),
            name: name.clone(),
        })
        .collect();
    folders.sort_by(|a, b| {
        a.name
            .to_lowercase()
            .cmp(&b.name.to_lowercase())
            .then_with(|| a.id.cmp(&b.id))
    });
    folders
}

fn extract_raw_ciphers_from_sync_value(
    sync_val: &serde_json::Value,
) -> HashMap<String, serde_json::Value> {
    let mut map = HashMap::new();
    let Some(obj) = sync_val.as_object() else {
        return map;
    };
    let ciphers_val = obj.get("ciphers").or_else(|| obj.get("Ciphers"));
    if let Some(serde_json::Value::Array(arr)) = ciphers_val {
        for entry in arr {
            if let Some(id) = entry
                .get("id")
                .or_else(|| entry.get("Id"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                map.insert(id.to_owned(), entry.clone());
            }
        }
    }
    map
}

fn build_raw_ciphers_from_sync_payload(
    payload: &SyncPayload,
) -> HashMap<String, serde_json::Value> {
    let mut map = HashMap::with_capacity(payload.ciphers.len());
    for cipher in &payload.ciphers {
        let id = cipher.id.trim();
        if !id.is_empty()
            && let Ok(val) = serde_json::to_value(cipher)
        {
            map.insert(id.to_owned(), val);
        }
    }
    map
}

fn decrypt_full_sync_snapshot(
    payload: &SyncPayload,
    user_key: &SymmetricKey,
    raw_ciphers: HashMap<String, serde_json::Value>,
    mode: DecryptionMode,
) -> Result<VaultSyncSnapshot, VaultError> {
    if mode == DecryptionMode::VerifyResume {
        for private_key in profile_private_keys(&payload.profile) {
            decrypt_cipher_string(private_key, user_key).map_err(|_| {
                VaultError::Crypto("resume user key failed private key verification".into())
            })?;
        }
    }
    let org_keys = decrypt_org_keys(&payload.profile, user_key);
    let folder_names = decrypt_folder_names(&payload.folders, user_key, mode)?;
    let mut items = Vec::new();
    for cipher in &payload.ciphers {
        if cipher.deleted_date.is_some() || cipher.cipher_type != 1 {
            continue;
        }
        let item_mode = if cipher.organization_id.is_none() {
            mode
        } else {
            DecryptionMode::BestEffort
        };
        if let Some(item) =
            decrypt_single_login_cipher(cipher, user_key, &org_keys, &folder_names, item_mode)
        {
            items.push(item);
        } else if item_mode == DecryptionMode::VerifyResume {
            return Err(VaultError::Crypto(
                "resume personal login verification failed".into(),
            ));
        }
    }
    let folders = sorted_vault_folders(&folder_names);
    Ok(VaultSyncSnapshot {
        org_keys,
        folders,
        items,
        raw_ciphers,
    })
}

#[cfg(test)]
fn verify_and_decrypt_with_user_key(
    payload: &SyncPayload,
    user_key: &SymmetricKey,
) -> Result<Vec<VaultLoginItem>, VaultError> {
    let mut snapshot = decrypt_full_sync_snapshot(
        payload,
        user_key,
        HashMap::new(),
        DecryptionMode::VerifyResume,
    )?;
    Ok(std::mem::take(&mut snapshot.items))
}

fn decrypt_with_user_key(
    payload: &SyncPayload,
    user_key: &SymmetricKey,
    mode: DecryptionMode,
) -> Result<Vec<VaultLoginItem>, VaultError> {
    let mut snapshot = decrypt_full_sync_snapshot(payload, user_key, HashMap::new(), mode)?;
    Ok(std::mem::take(&mut snapshot.items))
}

pub fn decrypt_sync_payload(
    payload: &SyncPayload,
    fallback_key: Option<&str>,
    master_password: &str,
    kdf: KdfConfig,
) -> Result<Vec<VaultLoginItem>, VaultError> {
    let master_key = derive_master_key(master_password, &payload.profile.email, kdf)?;
    decrypt_sync_payload_with_master_key(payload, fallback_key, &master_key)
}

/// Returns whether two registrable domains belong to a standard equivalent domain group
/// (for example `x.com` and `twitter.com`).
pub fn are_equivalent_registrable_domains(a: &str, b: &str) -> bool {
    const EQUIVALENT_GROUPS: &[&[&str]] = &[
        &["x.com", "twitter.com"],
        &["live.com", "outlook.com", "hotmail.com"],
        &["apple.com", "icloud.com", "me.com"],
    ];

    let norm_a = a.trim().trim_end_matches('.').to_ascii_lowercase();
    let norm_b = b.trim().trim_end_matches('.').to_ascii_lowercase();
    if norm_a.is_empty() || norm_b.is_empty() {
        return false;
    }
    if norm_a == norm_b {
        return true;
    }
    EQUIVALENT_GROUPS
        .iter()
        .any(|group| group.contains(&norm_a.as_str()) && group.contains(&norm_b.as_str()))
}

pub fn match_url_against_uri(tab_url: &str, login_uri: &VaultLoginUri) -> Option<OriginMatchKind> {
    let clean_tab_url = sanitize_external_http_url(tab_url).ok()?;
    let tab_origin = WebOrigin::from_url_str(&clean_tab_url)?;

    // Never offer an HTTPS-registered credential on a plaintext HTTP page.
    if login_uri.origin.scheme == HttpScheme::Https && tab_origin.scheme == HttpScheme::Http {
        return None;
    }

    match login_uri.match_mode {
        UriMatchMode::Never | UriMatchMode::Regex => None,
        UriMatchMode::Exact => {
            (clean_tab_url == login_uri.raw_url).then_some(OriginMatchKind::ExactOrigin)
        }
        UriMatchMode::StartsWith => (tab_origin == login_uri.origin
            && clean_tab_url.starts_with(&login_uri.raw_url))
        .then_some(OriginMatchKind::ExactOrigin),
        UriMatchMode::Host => {
            if tab_origin == login_uri.origin {
                Some(OriginMatchKind::ExactOrigin)
            } else if tab_origin.host == login_uri.origin.host
                && tab_origin.is_default_port()
                && login_uri.origin.is_default_port()
            {
                Some(OriginMatchKind::SameHost)
            } else {
                None
            }
        }
        UriMatchMode::Default => {
            if tab_origin == login_uri.origin {
                return Some(OriginMatchKind::ExactOrigin);
            }
            if tab_origin.host == login_uri.origin.host
                && tab_origin.is_default_port()
                && login_uri.origin.is_default_port()
            {
                return Some(OriginMatchKind::SameHost);
            }
            if tab_origin.is_default_port()
                && login_uri.origin.is_default_port()
                && let (Some(tab_reg), Some(uri_reg)) = (
                    tab_origin.registrable_domain(),
                    login_uri.origin.registrable_domain(),
                )
                && (tab_reg == uri_reg || are_equivalent_registrable_domains(&tab_reg, &uri_reg))
            {
                return Some(OriginMatchKind::RegistrableDomain);
            }
            None
        }
    }
}

fn best_item_match_for_url(item: &VaultLoginItem, tab_url: &str) -> Option<OriginMatchKind> {
    item.uris
        .iter()
        .filter_map(|u| match_url_against_uri(tab_url, u))
        .min()
}

pub const fn platform_device_type() -> &'static str {
    if cfg!(target_os = "macos") {
        "7"
    } else if cfg!(target_os = "windows") {
        "6"
    } else {
        "8"
    }
}

const fn platform_chrome_user_agent() -> &'static str {
    if cfg!(target_os = "macos") {
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"
    } else if cfg!(target_os = "windows") {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"
    } else {
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36"
    }
}

fn apply_bitwarden_client_headers<B>(req: ureq::RequestBuilder<B>) -> ureq::RequestBuilder<B> {
    req.header("Bitwarden-Client-Name", BITWARDEN_CLIENT_NAME)
        .header("Bitwarden-Client-Version", BITWARDEN_CLIENT_VERSION)
        .header("Device-Type", platform_device_type())
        .header("User-Agent", platform_chrome_user_agent())
}

/// HTTP client speaking the Bitwarden / Vaultwarden Prelogin / Token / Sync API.
#[derive(Clone)]
pub struct VaultwardenClient {
    server_url: String,
    device_id: String,
    agent: ureq::Agent,
    two_factor_providers: Arc<Mutex<HashMap<String, String>>>,
}

impl fmt::Debug for VaultwardenClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultwardenClient")
            .field("server_url", &self.server_url)
            .finish_non_exhaustive()
    }
}

impl VaultwardenClient {
    pub fn validate_server_url(raw: &str) -> Result<String, VaultError> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(VaultError::InvalidInput(
                "Bitwarden server URL cannot be empty".into(),
            ));
        }
        // Check userinfo on raw input before normalization so embedded credentials are never echoed.
        if let Ok(raw_parsed) = Url::parse(trimmed)
            && (!raw_parsed.username().is_empty() || raw_parsed.password().is_some())
        {
            return Err(VaultError::InvalidInput(
                "Bitwarden server URL cannot include userinfo credentials".into(),
            ));
        }
        let clean = sanitize_external_http_url(trimmed)
            .map_err(|e| VaultError::InvalidInput(e.to_string()))?;
        let parsed = Url::parse(&clean)
            .map_err(|e| VaultError::InvalidInput(format!("invalid URL: {e}")))?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(VaultError::InvalidInput(
                "Bitwarden server URL cannot include userinfo credentials".into(),
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(VaultError::InvalidInput(
                "Bitwarden server URL cannot include query or fragment".into(),
            ));
        }
        let origin = WebOrigin::from_url_str(&clean)
            .ok_or_else(|| VaultError::InvalidInput("missing server origin".into()))?;
        if origin.scheme == HttpScheme::Http && !origin.is_loopback() {
            return Err(VaultError::InsecureServerUrl(
                "HTTPS is required for non-loopback Bitwarden servers".into(),
            ));
        }
        Ok(clean.trim_end_matches('/').to_owned())
    }

    pub fn new(server_url: &str) -> Result<Self, VaultError> {
        Self::new_with_device_id(server_url, Uuid::new_v4())
    }

    pub fn new_with_device_id(server_url: &str, device_id: Uuid) -> Result<Self, VaultError> {
        let clean_url = Self::validate_server_url(server_url)?;
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(30)))
            .build();
        Ok(Self {
            server_url: clean_url,
            device_id: device_id.to_string(),
            agent: config.into(),
            two_factor_providers: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    pub fn two_factor_provider_for(&self, email: &str) -> Option<String> {
        let key = email.trim().to_lowercase();
        self.two_factor_providers
            .lock()
            .ok()
            .and_then(|map| map.get(&key).cloned())
    }

    pub fn set_two_factor_provider(&self, email: &str, provider: impl Into<String>) {
        let key = email.trim().to_lowercase();
        let prov = provider.into();
        let trimmed_prov = prov.trim();
        if !key.is_empty()
            && !trimmed_prov.is_empty()
            && let Ok(mut map) = self.two_factor_providers.lock()
        {
            map.insert(key, trimmed_prov.to_owned());
        }
    }

    pub fn prelogin(&self, email: &str) -> Result<KdfConfig, VaultError> {
        let email_lower = email.trim().to_lowercase();
        if email_lower.is_empty() {
            return Err(VaultError::InvalidInput("email cannot be empty".into()));
        }

        let primary_url = format!("{}/identity/accounts/prelogin", self.server_url);
        let mut resp = apply_bitwarden_client_headers(self.agent.post(&primary_url))
            .send_json(json!({ "email": email_lower }))
            .map_err(|e| VaultError::Network(format!("prelogin request failed: {e}")))?;

        if resp.status().as_u16() == 404 {
            let fallback_url = format!("{}/api/accounts/prelogin", self.server_url);
            resp = apply_bitwarden_client_headers(self.agent.post(&fallback_url))
                .send_json(json!({ "email": email_lower }))
                .map_err(|e| VaultError::Network(format!("prelogin fallback failed: {e}")))?;
        }

        let status = resp.status().as_u16();
        if status == 429 {
            return Err(VaultError::RateLimited(
                "prelogin endpoint returned HTTP 429".into(),
            ));
        }
        if !(200..300).contains(&status) {
            return Err(VaultError::Network(format!(
                "prelogin endpoint returned HTTP {status}"
            )));
        }

        let prelogin: PreloginResponse = resp
            .body_mut()
            .read_json()
            .map_err(|e| VaultError::Network(format!("invalid prelogin JSON: {e}")))?;

        KdfConfig::from_params(
            prelogin.kdf,
            prelogin.kdf_iterations,
            prelogin.kdf_memory,
            prelogin.kdf_parallelism,
        )
    }

    fn post_token(
        &self,
        grant: &[(&str, &str)],
        auth_email: Option<&str>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>), VaultError> {
        let device = [
            ("client_id", BITWARDEN_CLIENT_NAME),
            ("deviceType", platform_device_type()),
            ("deviceIdentifier", self.device_id.as_str()),
            ("deviceName", "Starstream Browser"),
        ];
        // Reserve the worst case for percent encoding so growth cannot leave secret copies.
        let fields = grant.iter().chain(&device).copied();
        let capacity = fields
            .clone()
            .map(|(name, value)| 3 * (name.len() + value.len()) + 2)
            .sum();
        let mut body = Zeroizing::new(String::with_capacity(capacity));
        url::form_urlencoded::Serializer::new(&mut *body)
            .extend_pairs(fields)
            .finish();
        let url = format!("{}/identity/connect/token", self.server_url);
        let mut request = apply_bitwarden_client_headers(self.agent.post(&url))
            .header("Content-Type", "application/x-www-form-urlencoded");
        if let Some(email) = auth_email {
            request = request.header("Auth-Email", email);
        }
        let mut response = request
            .send(body.as_bytes())
            .map_err(|e| VaultError::Network(format!("token request failed: {e}")))?;
        let status = response.status().as_u16();
        if auth_email.is_none() && matches!(status, 400 | 401) {
            return Err(VaultError::SessionExpired);
        }
        let data = Zeroizing::new(
            response
                .body_mut()
                .read_to_vec()
                .map_err(|e| VaultError::Network(e.to_string()))?,
        );
        Ok((status, data))
    }

    fn authenticate_token(
        &self,
        email_lower: &str,
        master_password_hash: &str,
        two_factor_code: Option<&str>,
    ) -> Result<TokenResponse, VaultError> {
        let auth_email = B64_URL.encode(email_lower.as_bytes());

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "password"),
            ("username", email_lower),
            ("password", master_password_hash),
            ("scope", "api offline_access"),
        ];
        let clean_two_factor = two_factor_code.map(str::trim).filter(|c| !c.is_empty());
        let selected_provider = self
            .two_factor_provider_for(email_lower)
            .unwrap_or_else(|| "0".to_owned());
        if let Some(code) = clean_two_factor {
            form.push(("twoFactorToken", code));
            form.push(("twoFactorProvider", selected_provider.as_str()));
            form.push(("twoFactorRemember", "0"));
        }

        let (status, body) = self.post_token(&form, Some(&auth_email))?;
        if matches!(status, 400 | 401 | 403 | 429) {
            let body_text = std::str::from_utf8(&body).unwrap_or_default();
            let err = parse_token_error_response(status, body_text, clean_two_factor.is_some());
            if err == VaultError::TwoFactorRequired {
                self.set_two_factor_provider(email_lower, select_two_factor_provider(body_text));
            }
            return Err(err);
        }
        if !(200..300).contains(&status) {
            return Err(VaultError::Network(format!(
                "token endpoint returned HTTP {status}"
            )));
        }

        if let Ok(mut map) = self.two_factor_providers.lock() {
            map.remove(email_lower);
        }

        serde_json::from_slice(&body).map_err(|_| VaultError::Network("invalid token JSON".into()))
    }

    pub fn refresh_and_sync(&self, resume: &VaultSessionResumeMaterial) -> VaultRestoreOutcome {
        let mut token = match resume
            .verify_user_key()
            .and_then(|()| self.refresh_token(resume))
        {
            Ok(token) => token,
            Err(error) => {
                return VaultRestoreOutcome {
                    result: Err(error),
                    updated_resume: None,
                };
            }
        };
        let rotated = token
            .refresh_token
            .take_if(|v| !v.is_empty() && v != resume.refresh_token.expose_secret());
        let mut updated_resume = rotated.map(|value| {
            let mut updated = resume.clone();
            updated.refresh_token = SecretString::new(value);
            updated
        });
        let result = self.sync_resumed_vault(resume, &mut token);
        if result.is_ok() && updated_resume.is_none() {
            updated_resume = Some(resume.clone());
        }
        VaultRestoreOutcome {
            result,
            updated_resume,
        }
    }

    fn refresh_token(
        &self,
        resume: &VaultSessionResumeMaterial,
    ) -> Result<TokenResponse, VaultError> {
        #[derive(Deserialize)]
        struct Failure<'a> {
            error: &'a str,
        }
        if self.server_url != resume.server_url || self.device_id != resume.device_id {
            return Err(VaultError::SessionExpired);
        }
        let (status, body) = self.post_token(
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", resume.refresh_token.expose_secret()),
            ],
            None,
        )?;
        if serde_json::from_slice::<Failure>(&body).is_ok_and(|f| f.error == "invalid_grant") {
            return Err(VaultError::SessionExpired);
        }
        if !(200..300).contains(&status) {
            return Err(VaultError::Network(format!("refresh HTTP {status}")));
        }
        serde_json::from_slice(&body)
            .map_err(|_| VaultError::Network("invalid refresh response".into()))
    }

    fn sync_resumed_vault(
        &self,
        resume: &VaultSessionResumeMaterial,
        token: &mut TokenResponse,
    ) -> Result<VaultwardenVault, VaultError> {
        let (payload, raw_ciphers) =
            self.fetch_sync_with_raw(&token.access_token)
                .map_err(|err| match err {
                    VaultError::Unauthorized(_) => VaultError::SessionExpired,
                    other => other,
                })?;
        if payload.profile.email.trim().to_lowercase() != resume.email_lower {
            return Err(VaultError::SessionExpired);
        }
        if let (Some(expected), Some(key)) = (
            &resume.encrypted_key_sha256,
            payload.profile.key.as_deref().or(token.key.as_deref()),
        ) && *expected != hex_sha256(key.as_bytes())
        {
            return Err(VaultError::SessionExpired);
        }
        let mut snapshot = decrypt_full_sync_snapshot(
            &payload,
            &resume.user_key,
            raw_ciphers,
            DecryptionMode::VerifyResume,
        )?;
        Ok(VaultwardenVault {
            resume: None,
            unlocked: Some(UnlockedVault {
                server_url: self.server_url.clone(),
                email: resume.email_lower.clone(),
                access_token: SecretString::new(std::mem::take(&mut token.access_token)),
                user_key: resume.user_key.clone(),
                org_keys: std::mem::take(&mut snapshot.org_keys),
                folders: std::mem::take(&mut snapshot.folders),
                items: std::mem::take(&mut snapshot.items),
                raw_ciphers: std::mem::take(&mut snapshot.raw_ciphers),
            }),
        })
    }

    fn execute_authenticated_request<F>(
        &self,
        access_token: &str,
        resume: Option<&VaultSessionResumeMaterial>,
        mut send: F,
    ) -> VaultApiOutcome<(u16, Zeroizing<Vec<u8>>)>
    where
        F: FnMut(&str) -> Result<(u16, Zeroizing<Vec<u8>>), VaultError>,
    {
        let first = match send(access_token) {
            Ok(resp) => resp,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };
        if first.0 != 401 {
            return VaultApiOutcome {
                result: Ok(first),
                updated_access_token: None,
                updated_resume: None,
            };
        }
        let Some(resume_mat) = resume else {
            return VaultApiOutcome {
                result: Err(VaultError::Unauthorized(
                    "Bitwarden rejected access token".into(),
                )),
                updated_access_token: None,
                updated_resume: None,
            };
        };

        let mut token = match resume_mat
            .verify_user_key()
            .and_then(|()| self.refresh_token(resume_mat))
        {
            Ok(tok) => tok,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };
        let rotated = token
            .refresh_token
            .take_if(|v| !v.is_empty() && v != resume_mat.refresh_token.expose_secret());
        let updated_resume = rotated.map(|value| {
            let mut updated = resume_mat.clone();
            updated.refresh_token = SecretString::new(value);
            updated
        });
        let new_access = SecretString::new(std::mem::take(&mut token.access_token));
        let retry = send(new_access.expose_secret());
        let final_res = match retry {
            Ok((401 | 403, _)) => Err(VaultError::SessionExpired),
            other => other,
        };
        VaultApiOutcome {
            result: final_res,
            updated_access_token: Some(new_access),
            updated_resume,
        }
    }

    fn send_authorized_get(
        &self,
        url: &str,
        access_token: &str,
    ) -> Result<(u16, Zeroizing<Vec<u8>>), VaultError> {
        let auth_value = Zeroizing::new(format!("Bearer {access_token}"));
        let mut resp = apply_bitwarden_client_headers(self.agent.get(url))
            .header("Authorization", auth_value.as_str())
            .call()
            .map_err(|e| VaultError::Network(format!("GET request failed: {e}")))?;
        let status = resp.status().as_u16();
        let data = Zeroizing::new(
            resp.body_mut()
                .read_to_vec()
                .map_err(|e| VaultError::Network(format!("failed reading GET response: {e}")))?,
        );
        Ok((status, data))
    }

    fn send_authorized_json(
        &self,
        is_put: bool,
        url: &str,
        access_token: &str,
        body_bytes: &[u8],
    ) -> Result<(u16, Zeroizing<Vec<u8>>), VaultError> {
        let auth_value = Zeroizing::new(format!("Bearer {access_token}"));
        let req = if is_put {
            apply_bitwarden_client_headers(self.agent.put(url))
        } else {
            apply_bitwarden_client_headers(self.agent.post(url))
        };
        let mut resp = req
            .header("Authorization", auth_value.as_str())
            .header("Content-Type", "application/json")
            .send(body_bytes)
            .map_err(|e| VaultError::Network(format!("API request failed: {e}")))?;
        let status = resp.status().as_u16();
        let data = Zeroizing::new(
            resp.body_mut()
                .read_to_vec()
                .map_err(|e| VaultError::Network(format!("failed reading API response: {e}")))?,
        );
        Ok((status, data))
    }

    fn fetch_sync_with_raw(
        &self,
        access_token: &str,
    ) -> Result<(SyncPayload, HashMap<String, serde_json::Value>), VaultError> {
        let url = format!("{}/api/sync", self.server_url);
        let (status, bytes) = self.send_authorized_get(&url, access_token)?;
        Self::parse_sync_response(status, &bytes)
    }

    fn parse_sync_response(
        status: u16,
        bytes: &[u8],
    ) -> Result<(SyncPayload, HashMap<String, serde_json::Value>), VaultError> {
        if status == 429 {
            return Err(VaultError::RateLimited(
                "sync endpoint returned HTTP 429".into(),
            ));
        }
        if status == 401 || status == 403 {
            return Err(VaultError::Unauthorized(
                "Bitwarden rejected access token".into(),
            ));
        }
        if !(200..300).contains(&status) {
            return Err(VaultError::Network(format!(
                "sync endpoint returned HTTP {status}"
            )));
        }
        let mut raw_val: serde_json::Value = serde_json::from_slice(bytes)
            .map_err(|e| VaultError::Network(format!("invalid sync JSON: {e}")))?;
        let raw_ciphers = extract_raw_ciphers_from_sync_value(&raw_val);
        let payload_res = serde_json::from_value::<SyncPayload>(raw_val.clone())
            .map_err(|e| VaultError::Network(format!("invalid sync JSON: {e}")));
        zeroize_json_value(&mut raw_val);
        Ok((payload_res?, raw_ciphers))
    }

    fn validate_cipher_id(cipher_id: &str) -> Result<&str, VaultError> {
        let id = cipher_id.trim();
        if id.is_empty()
            || id.contains('/')
            || id.contains('\\')
            || id.contains('?')
            || id.contains('#')
            || id.contains("..")
            || id.chars().any(char::is_whitespace)
        {
            return Err(VaultError::InvalidInput("invalid cipher ID".into()));
        }
        Ok(id)
    }

    fn sanitize_login_input_uris(raw_uris: &[String]) -> Result<Vec<String>, VaultError> {
        let mut clean = Vec::new();
        for raw in raw_uris {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let sanitized = sanitize_vault_login_uri(trimmed)
                .map_err(|e| VaultError::InvalidInput(format!("URI が無効です ({e})")))?;
            clean.push(sanitized);
        }
        Ok(clean)
    }

    fn encrypt_optional_secret(
        val: Option<&SecretString>,
        key: &SymmetricKey,
    ) -> Result<serde_json::Value, VaultError> {
        match val
            .map(SecretString::expose_secret)
            .filter(|s| !s.is_empty())
        {
            Some(plain) => Ok(serde_json::Value::String(encrypt_cipher_utf8(plain, key)?)),
            None => Ok(serde_json::Value::Null),
        }
    }

    fn parse_cipher_mutation_response(
        status: u16,
        bytes: &[u8],
        fallback_sent: Option<serde_json::Value>,
        ctx: &VaultSessionContext,
    ) -> Result<VaultCipherMutation, VaultError> {
        if status == 429 {
            return Err(VaultError::RateLimited(
                "cipher API returned HTTP 429".into(),
            ));
        }
        if status == 401 || status == 403 {
            return Err(VaultError::Unauthorized(
                "Bitwarden rejected access token".into(),
            ));
        }
        if status == 404 {
            return Err(VaultError::ItemNotFound("cipher not found".into()));
        }
        if !(200..300).contains(&status) {
            return Err(VaultError::Network(format!(
                "cipher API returned HTTP {status}"
            )));
        }
        let raw_cipher: serde_json::Value = if bytes.is_empty() {
            fallback_sent.ok_or_else(|| VaultError::Network("empty cipher API response".into()))?
        } else {
            serde_json::from_slice(bytes)
                .map_err(|e| VaultError::Network(format!("invalid cipher JSON: {e}")))?
        };
        let sync_cipher: SyncCipher = serde_json::from_value(raw_cipher.clone())
            .map_err(|e| VaultError::Network(format!("invalid cipher structure: {e}")))?;
        let item = decrypt_single_login_cipher(
            &sync_cipher,
            &ctx.user_key,
            &ctx.org_keys,
            &ctx.folder_names,
            DecryptionMode::BestEffort,
        )
        .ok_or_else(|| VaultError::Crypto("failed to decrypt saved cipher response".into()))?;
        Ok(VaultCipherMutation { item, raw_cipher })
    }

    /// Creates a new Login cipher (`POST /api/ciphers`) encrypted with the user's symmetric key.
    pub fn create_login_cipher(
        &self,
        ctx: &VaultSessionContext,
        input: &LoginCipherInput,
    ) -> VaultApiOutcome<VaultCipherMutation> {
        let name = input.name.trim();
        if name.is_empty() {
            return VaultApiOutcome {
                result: Err(VaultError::InvalidInput("項目名を入力してください".into())),
                updated_access_token: None,
                updated_resume: None,
            };
        }
        let clean_uris = match Self::sanitize_login_input_uris(&input.uris) {
            Ok(uris) => uris,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };
        let body_res = (|| -> Result<Zeroizing<Vec<u8>>, VaultError> {
            let enc_name = encrypt_cipher_utf8(name, &ctx.user_key)?;
            let enc_user = Self::encrypt_optional_secret(input.username.as_ref(), &ctx.user_key)?;
            let enc_pw = Self::encrypt_optional_secret(input.password.as_ref(), &ctx.user_key)?;
            let enc_totp = Self::encrypt_optional_secret(input.totp.as_ref(), &ctx.user_key)?;
            let mut enc_uris = Vec::with_capacity(clean_uris.len());
            for u in &clean_uris {
                enc_uris.push(json!({
                    "uri": encrypt_cipher_utf8(u, &ctx.user_key)?,
                    "match": serde_json::Value::Null,
                }));
            }
            let folder_val = input
                .folder_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map_or(serde_json::Value::Null, |s| {
                    serde_json::Value::String(s.to_owned())
                });
            let payload = json!({
                "type": 1,
                "name": enc_name,
                "folderId": folder_val,
                "favorite": false,
                "reprompt": 0,
                "notes": serde_json::Value::Null,
                "login": {
                    "username": enc_user,
                    "password": enc_pw,
                    "totp": enc_totp,
                    "uris": enc_uris,
                }
            });
            serde_json::to_vec(&payload)
                .map(Zeroizing::new)
                .map_err(|e| VaultError::Crypto(format!("cipher JSON serialize failed: {e}")))
        })();
        let body_bytes = match body_res {
            Ok(b) => b,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };
        let url = format!("{}/api/ciphers", self.server_url);
        let outcome = self.execute_authenticated_request(
            ctx.access_token.expose_secret(),
            ctx.resume.as_ref(),
            |tok| self.send_authorized_json(false, &url, tok, &body_bytes),
        );
        let result = outcome.result.and_then(|(status, resp_bytes)| {
            Self::parse_cipher_mutation_response(status, &resp_bytes, None, ctx)
        });
        VaultApiOutcome {
            result,
            updated_access_token: outcome.updated_access_token,
            updated_resume: outcome.updated_resume,
        }
    }

    fn resolve_cipher_active_key<'a>(
        raw_obj: &serde_json::Map<String, serde_json::Value>,
        ctx: &'a VaultSessionContext,
    ) -> Result<(&'a SymmetricKey, Option<SymmetricKey>), VaultError> {
        let org_id = raw_obj
            .get("organizationId")
            .or_else(|| raw_obj.get("OrganizationId"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let base_key = match org_id {
            Some(oid) => ctx
                .org_keys
                .get(oid)
                .ok_or_else(|| VaultError::Crypto("missing organization key for cipher".into()))?,
            None => &ctx.user_key,
        };
        let enc_cipher_key = raw_obj
            .get("key")
            .or_else(|| raw_obj.get("Key"))
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let per_cipher_key = match enc_cipher_key {
            Some(enc) => Some(decrypt_symmetric_key_cipher_string(enc, base_key)?),
            None => None,
        };
        Ok((base_key, per_cipher_key))
    }

    fn extract_existing_uri_match_modes(
        login_obj: &serde_json::Map<String, serde_json::Value>,
        active_key: &SymmetricKey,
    ) -> HashMap<String, serde_json::Value> {
        let mut match_modes = HashMap::new();
        let uris_val = login_obj.get("uris").or_else(|| login_obj.get("Uris"));
        if let Some(serde_json::Value::Array(arr)) = uris_val {
            for entry in arr {
                if let Some(enc_uri) = entry
                    .get("uri")
                    .or_else(|| entry.get("Uri"))
                    .and_then(serde_json::Value::as_str)
                    && let Ok(plain) = decrypt_cipher_string(enc_uri, active_key)
                    && let Ok(text) = std::str::from_utf8(&plain)
                    && let Ok(sanitized) = sanitize_vault_login_uri(text)
                {
                    let m = entry
                        .get("match")
                        .or_else(|| entry.get("Match"))
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    match_modes.entry(sanitized).or_insert(m);
                }
            }
        }
        match_modes
    }

    fn append_password_history_if_changed(
        obj: &mut serde_json::Map<String, serde_json::Value>,
        input: &LoginCipherInput,
        active_key: &SymmetricKey,
    ) {
        let old_enc_password = obj
            .get("login")
            .or_else(|| obj.get("Login"))
            .and_then(serde_json::Value::as_object)
            .and_then(|l| l.get("password").or_else(|| l.get("Password")))
            .and_then(serde_json::Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let Some(old_enc) = old_enc_password else {
            return;
        };
        let old_plain = decrypt_cipher_string(&old_enc, active_key).ok();
        let old_str = old_plain
            .as_ref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .filter(|s| !s.is_empty());
        let new_str = input
            .password
            .as_ref()
            .map(SecretString::expose_secret)
            .filter(|s| !s.is_empty());
        if old_str.is_none() || old_str == new_str {
            return;
        }
        let hist_entry = json!({
            "lastUsedDate": current_rfc3339_utc_timestamp(),
            "password": old_enc,
        });
        let existing = obj
            .remove("PasswordHistory")
            .or_else(|| obj.remove("passwordHistory"));
        let mut history = match existing {
            Some(serde_json::Value::Array(arr)) => arr,
            _ => Vec::new(),
        };
        history.push(hist_entry);
        obj.insert("passwordHistory".into(), serde_json::Value::Array(history));
    }

    fn json_case_key<'a>(
        map: &serde_json::Map<String, serde_json::Value>,
        pascal: &'a str,
        camel: &'a str,
    ) -> &'a str {
        if map.contains_key(pascal) && !map.contains_key(camel) {
            pascal
        } else {
            camel
        }
    }

    fn apply_login_edit_to_raw_cipher(
        raw_val: &mut serde_json::Value,
        input: &LoginCipherInput,
        clean_uris: &[String],
        ctx: &VaultSessionContext,
    ) -> Result<(), VaultError> {
        let obj = raw_val
            .as_object_mut()
            .ok_or_else(|| VaultError::Crypto("cipher JSON is not an object".into()))?;
        let (base_key, per_cipher_key) = Self::resolve_cipher_active_key(obj, ctx)?;
        let active_key = per_cipher_key.as_ref().unwrap_or(base_key);

        Self::append_password_history_if_changed(obj, input, active_key);

        let name_key = Self::json_case_key(obj, "Name", "name");
        obj.insert(
            name_key.into(),
            serde_json::Value::String(encrypt_cipher_utf8(input.name.trim(), active_key)?),
        );
        let folder_key = Self::json_case_key(obj, "FolderId", "folderId");
        let folder_val = input
            .folder_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map_or(serde_json::Value::Null, |s| {
                serde_json::Value::String(s.to_owned())
            });
        obj.insert(folder_key.into(), folder_val);
        if !obj.contains_key("type") && !obj.contains_key("Type") {
            obj.insert("type".into(), json!(1));
        }

        let login_key = Self::json_case_key(obj, "Login", "login");
        if !obj.get(login_key).is_some_and(serde_json::Value::is_object) {
            obj.insert(login_key.into(), json!({}));
        }
        let login_obj = obj
            .get_mut(login_key)
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(|| VaultError::Crypto("missing login object in cipher".into()))?;

        let existing_match_modes = Self::extract_existing_uri_match_modes(login_obj, active_key);
        let user_key_name = Self::json_case_key(login_obj, "Username", "username");
        let pw_key_name = Self::json_case_key(login_obj, "Password", "password");
        let totp_key_name = Self::json_case_key(login_obj, "Totp", "totp");
        let uris_key_name = Self::json_case_key(login_obj, "Uris", "uris");

        login_obj.insert(
            user_key_name.into(),
            Self::encrypt_optional_secret(input.username.as_ref(), active_key)?,
        );
        login_obj.insert(
            pw_key_name.into(),
            Self::encrypt_optional_secret(input.password.as_ref(), active_key)?,
        );
        login_obj.insert(
            totp_key_name.into(),
            Self::encrypt_optional_secret(input.totp.as_ref(), active_key)?,
        );

        let mut enc_uris = Vec::with_capacity(clean_uris.len());
        for u in clean_uris {
            let match_mode = existing_match_modes
                .get(u)
                .cloned()
                .unwrap_or(serde_json::Value::Null);
            enc_uris.push(json!({
                "uri": encrypt_cipher_utf8(u, active_key)?,
                "match": match_mode,
            }));
        }
        login_obj.insert(uris_key_name.into(), serde_json::Value::Array(enc_uris));
        Ok(())
    }

    fn fetch_raw_cipher_for_edit(
        &self,
        url: &str,
        valid_id: &str,
        ctx: &VaultSessionContext,
        fallback_raw_cipher: Option<&serde_json::Value>,
    ) -> VaultApiOutcome<serde_json::Value> {
        let get_outcome = self.execute_authenticated_request(
            ctx.access_token.expose_secret(),
            ctx.resume.as_ref(),
            |tok| self.send_authorized_get(url, tok),
        );
        let result = match get_outcome.result {
            Ok((status, bytes)) if (200..300).contains(&status) => serde_json::from_slice(&bytes)
                .map_err(|e| VaultError::Network(format!("invalid GET cipher JSON: {e}"))),
            Ok((404 | 405, _)) => fallback_raw_cipher
                .cloned()
                .ok_or_else(|| VaultError::ItemNotFound(valid_id.to_owned())),
            Ok((429, _)) => Err(VaultError::RateLimited(
                "cipher GET returned HTTP 429".into(),
            )),
            Ok((401 | 403, _)) => Err(VaultError::Unauthorized(
                "Bitwarden rejected access token".into(),
            )),
            Ok((status, _)) => Err(VaultError::Network(format!(
                "cipher GET returned HTTP {status}"
            ))),
            Err(err) => Err(err),
        };
        VaultApiOutcome {
            result,
            updated_access_token: get_outcome.updated_access_token,
            updated_resume: get_outcome.updated_resume,
        }
    }

    /// Updates an existing Login cipher (`GET /api/ciphers/{id}` + `PUT /api/ciphers/{id}`),
    /// preserving all unedited fields, per-cipher/org keys, and appending `passwordHistory`.
    pub fn update_login_cipher(
        &self,
        ctx: &VaultSessionContext,
        cipher_id: &str,
        input: &LoginCipherInput,
        fallback_raw_cipher: Option<&serde_json::Value>,
    ) -> VaultApiOutcome<VaultCipherMutation> {
        let valid_id = match Self::validate_cipher_id(cipher_id) {
            Ok(id) => id,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };
        if input.name.trim().is_empty() {
            return VaultApiOutcome {
                result: Err(VaultError::InvalidInput("項目名を入力してください".into())),
                updated_access_token: None,
                updated_resume: None,
            };
        }
        let clean_uris = match Self::sanitize_login_input_uris(&input.uris) {
            Ok(uris) => uris,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };

        let url = format!("{}/api/ciphers/{valid_id}", self.server_url);
        let fetched = self.fetch_raw_cipher_for_edit(&url, valid_id, ctx, fallback_raw_cipher);
        let mut updated_access = fetched.updated_access_token;
        let mut updated_resume = fetched.updated_resume;
        let mut base_cipher = match fetched.result {
            Ok(val) => val,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: updated_access,
                    updated_resume,
                };
            }
        };

        let body_bytes =
            match Self::apply_login_edit_to_raw_cipher(&mut base_cipher, input, &clean_uris, ctx)
                .and_then(|()| {
                    serde_json::to_vec(&base_cipher)
                        .map(Zeroizing::new)
                        .map_err(|e| {
                            VaultError::Crypto(format!("cipher JSON serialize failed: {e}"))
                        })
                }) {
                Ok(b) => b,
                Err(err) => {
                    zeroize_json_value(&mut base_cipher);
                    return VaultApiOutcome {
                        result: Err(err),
                        updated_access_token: updated_access,
                        updated_resume,
                    };
                }
            };

        let active_token = updated_access.as_ref().map_or(
            ctx.access_token.expose_secret(),
            SecretString::expose_secret,
        );
        let active_resume = updated_resume.as_ref().or(ctx.resume.as_ref());
        let put_outcome = self.execute_authenticated_request(active_token, active_resume, |tok| {
            self.send_authorized_json(true, &url, tok, &body_bytes)
        });
        if put_outcome.updated_access_token.is_some() {
            updated_access = put_outcome.updated_access_token;
        }
        if put_outcome.updated_resume.is_some() {
            updated_resume = put_outcome.updated_resume;
        }

        let result = put_outcome.result.and_then(|(status, resp_bytes)| {
            Self::parse_cipher_mutation_response(
                status,
                &resp_bytes,
                Some(base_cipher.clone()),
                ctx,
            )
        });
        zeroize_json_value(&mut base_cipher);
        VaultApiOutcome {
            result,
            updated_access_token: updated_access,
            updated_resume,
        }
    }

    /// Moves a cipher to the server trash (`PUT /api/ciphers/{id}/delete`).
    pub fn delete_cipher_to_trash(
        &self,
        ctx: &VaultSessionContext,
        cipher_id: &str,
    ) -> VaultApiOutcome<String> {
        let valid_id = match Self::validate_cipher_id(cipher_id) {
            Ok(id) => id,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };
        let url = format!("{}/api/ciphers/{valid_id}/delete", self.server_url);
        let outcome = self.execute_authenticated_request(
            ctx.access_token.expose_secret(),
            ctx.resume.as_ref(),
            |tok| self.send_authorized_json(true, &url, tok, b""),
        );
        let result = outcome.result.and_then(|(status, _)| {
            if status == 429 {
                Err(VaultError::RateLimited(
                    "cipher delete returned HTTP 429".into(),
                ))
            } else if status == 401 || status == 403 {
                Err(VaultError::Unauthorized(
                    "Bitwarden rejected access token".into(),
                ))
            } else if status == 404 {
                Err(VaultError::ItemNotFound(valid_id.to_owned()))
            } else if (200..300).contains(&status) {
                Ok(valid_id.to_owned())
            } else {
                Err(VaultError::Network(format!(
                    "cipher delete returned HTTP {status}"
                )))
            }
        });
        VaultApiOutcome {
            result,
            updated_access_token: outcome.updated_access_token,
            updated_resume: outcome.updated_resume,
        }
    }

    /// Manually resyncs folders, org keys, ciphers, and raw cipher JSON (`GET /api/sync`).
    pub fn resync_vault(&self, ctx: &VaultSessionContext) -> VaultApiOutcome<VaultSyncSnapshot> {
        let url = format!("{}/api/sync", self.server_url);
        let outcome = self.execute_authenticated_request(
            ctx.access_token.expose_secret(),
            ctx.resume.as_ref(),
            |tok| self.send_authorized_get(&url, tok),
        );
        let result = outcome.result.and_then(|(status, bytes)| {
            let (payload, raw_ciphers) = Self::parse_sync_response(status, &bytes)?;
            decrypt_full_sync_snapshot(
                &payload,
                &ctx.user_key,
                raw_ciphers,
                DecryptionMode::BestEffort,
            )
        });
        VaultApiOutcome {
            result,
            updated_access_token: outcome.updated_access_token,
            updated_resume: outcome.updated_resume,
        }
    }
}

pub struct VaultRestoreOutcome {
    pub result: Result<VaultwardenVault, VaultError>,
    /// Present on success and whenever refresh rotated the token before sync failed.
    pub updated_resume: Option<VaultSessionResumeMaterial>,
}

fn hex_sha256(bytes: &[u8]) -> String {
    crate::updater::hex_digest(&Sha256::digest(bytes))
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultSessionResumeMaterial {
    pub(crate) server_url: String,
    pub(crate) email_lower: String,
    pub(crate) device_id: String,
    refresh_token: SecretString,
    encrypted_key_sha256: Option<String>,
    user_key_sha256: String,
    user_key: SymmetricKey,
}
impl fmt::Debug for VaultSessionResumeMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultSessionResumeMaterial([REDACTED])")
    }
}

#[derive(Serialize, Deserialize)]
struct SessionRecord<'a> {
    server_url: &'a str,
    email_lower: &'a str,
    device_id: &'a str,
    refresh_token: &'a str,
    #[serde(default)]
    encrypted_key_sha256: Option<&'a str>,
    user_key_sha256: &'a str,
    user_key: &'a str,
}
impl VaultSessionResumeMaterial {
    const HEADER: &[u8; 4] = b"SSK1";

    fn device_cipher(hardware_uuid: &[u8; 16]) -> (Aes256Gcm, [u8; 20]) {
        let mut key = Zeroizing::new([0_u8; 32]);
        Hkdf::<Sha256>::new(None, hardware_uuid)
            .expand(b"starstream.keychain.device-bind.v1", &mut *key)
            .expect("32 bytes fit within the HKDF-SHA256 output limit");
        let mut aad = [0; 20];
        aad[..4].copy_from_slice(Self::HEADER);
        aad[4..].copy_from_slice(hardware_uuid);
        (Aes256Gcm::new((&*key).into()), aad)
    }

    pub fn seal_for_device(
        &self,
        hardware_uuid: &[u8; 16],
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let (cipher, aad) = Self::device_cipher(hardware_uuid);
        let nonce = AesGcmNonce::try_generate()
            .map_err(|_| VaultError::Crypto("session nonce generation failed".into()))?;
        let mut body = self.to_bytes()?;
        cipher
            .encrypt_in_place(&nonce, &aad, &mut *body)
            .map_err(|_| VaultError::Crypto("session encryption failed".into()))?;
        let mut blob = Zeroizing::new(Vec::with_capacity(
            Self::HEADER.len() + nonce.len() + body.len(),
        ));
        blob.extend_from_slice(Self::HEADER);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&body);
        Ok(blob)
    }

    pub fn open_for_device(blob: &[u8], hardware_uuid: &[u8; 16]) -> Result<Self, VaultError> {
        let (nonce, body) = blob
            .strip_prefix(Self::HEADER)
            .and_then(<[u8]>::split_first_chunk::<12>)
            .ok_or(VaultError::SessionExpired)?;
        let (cipher, aad) = Self::device_cipher(hardware_uuid);
        let mut plaintext = Zeroizing::new(body.to_vec());
        cipher
            .decrypt_in_place(nonce.into(), &aad, &mut *plaintext)
            .map_err(|_| VaultError::SessionExpired)?;
        Self::from_bytes(&plaintext)
    }

    fn verify_user_key(&self) -> Result<(), VaultError> {
        let digest = Zeroizing::new(hex_sha256(&self.user_key.to_encoded_bytes()));
        if self.user_key_sha256 != *digest {
            return Err(VaultError::Crypto(
                "resume user key integrity check failed".into(),
            ));
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let key = Zeroizing::new(B64.encode(&*self.user_key.to_encoded_bytes()));
        let record = SessionRecord {
            server_url: &self.server_url,
            email_lower: &self.email_lower,
            device_id: &self.device_id,
            refresh_token: self.refresh_token.expose_secret(),
            encrypted_key_sha256: self.encrypted_key_sha256.as_deref(),
            user_key_sha256: &self.user_key_sha256,
            user_key: &key,
        };
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            512 + 6
                * (record.server_url.len()
                    + record.email_lower.len()
                    + record.device_id.len()
                    + record.refresh_token.len()
                    + key.len()),
        ));
        serde_json::to_writer(&mut *bytes, &record).map_err(|_| VaultError::SessionExpired)?;
        Ok(bytes)
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        let record: SessionRecord =
            serde_json::from_slice(bytes).map_err(|_| VaultError::SessionExpired)?;
        if record.refresh_token.is_empty()
            || record.email_lower.is_empty()
            || Uuid::parse_str(record.device_id).is_err()
        {
            return Err(VaultError::SessionExpired);
        }
        let mut key = Zeroizing::new(vec![0; record.user_key.len()]);
        let n = B64
            .decode_slice(record.user_key, &mut key)
            .map_err(|_| VaultError::SessionExpired)?;
        let resume = Self {
            server_url: record.server_url.into(),
            email_lower: record.email_lower.into(),
            device_id: record.device_id.into(),
            refresh_token: SecretString::new(record.refresh_token),
            encrypted_key_sha256: record.encrypted_key_sha256.map(str::to_owned),
            user_key_sha256: record.user_key_sha256.into(),
            user_key: SymmetricKey::from_bytes(&key[..n])
                .map_err(|_| VaultError::SessionExpired)?,
        };
        resume.verify_user_key()?;
        Ok(resume)
    }
}

/// In-memory Bitwarden session holding decrypted Login items until [`Self::lock`] or drop.
#[derive(Default)]
pub struct VaultwardenVault {
    resume: Option<VaultSessionResumeMaterial>,
    unlocked: Option<UnlockedVault>,
}

struct UnlockedVault {
    server_url: String,
    email: String,
    access_token: SecretString,
    user_key: SymmetricKey,
    org_keys: HashMap<String, SymmetricKey>,
    folders: Vec<VaultFolder>,
    items: Vec<VaultLoginItem>,
    raw_ciphers: HashMap<String, serde_json::Value>,
}

impl Zeroize for UnlockedVault {
    fn zeroize(&mut self) {
        self.server_url.zeroize();
        self.email.zeroize();
        self.access_token.zeroize();
        self.user_key.zeroize();
        for (mut k, mut v) in self.org_keys.drain() {
            k.zeroize();
            v.zeroize();
        }
        self.folders.zeroize();
        self.items.zeroize();
        for (mut k, mut v) in self.raw_ciphers.drain() {
            k.zeroize();
            zeroize_json_value(&mut v);
        }
    }
}

impl Drop for UnlockedVault {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl fmt::Debug for VaultwardenVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultwardenVault")
            .field("resume", &self.resume)
            .field("is_unlocked", &self.is_unlocked())
            .field(
                "item_count",
                &self.unlocked.as_ref().map_or(0, |u| u.items.len()),
            )
            .field(
                "folder_count",
                &self.unlocked.as_ref().map_or(0, |u| u.folders.len()),
            )
            .finish()
    }
}

impl VaultwardenVault {
    pub fn new() -> Self {
        Self::default()
    }

    pub const fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn unlocked_email(&self) -> Option<&str> {
        self.unlocked.as_ref().map(|u| u.email.as_str())
    }

    pub fn unlocked_server_url(&self) -> Option<&str> {
        self.unlocked.as_ref().map(|u| u.server_url.as_str())
    }

    pub fn item_count(&self) -> usize {
        self.unlocked.as_ref().map_or(0, |u| u.items.len())
    }

    pub fn folders(&self) -> &[VaultFolder] {
        self.unlocked.as_ref().map_or(&[], |u| u.folders.as_slice())
    }

    pub fn items(&self) -> &[VaultLoginItem] {
        self.unlocked.as_ref().map_or(&[], |u| u.items.as_slice())
    }

    pub fn item_by_id(&self, cipher_id: &str) -> Option<&VaultLoginItem> {
        self.unlocked
            .as_ref()?
            .items
            .iter()
            .find(|i| i.cipher_id == cipher_id)
    }

    pub fn raw_cipher_clone(&self, cipher_id: &str) -> Option<serde_json::Value> {
        self.unlocked.as_ref()?.raw_ciphers.get(cipher_id).cloned()
    }

    pub fn session_context(
        &self,
        resume: Option<&VaultSessionResumeMaterial>,
    ) -> Result<VaultSessionContext, VaultError> {
        let inner = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let folder_names = inner
            .folders
            .iter()
            .map(|f| (f.id.clone(), f.name.clone()))
            .collect();
        Ok(VaultSessionContext {
            server_url: inner.server_url.clone(),
            email: inner.email.clone(),
            access_token: inner.access_token.clone(),
            user_key: inner.user_key.clone(),
            org_keys: inner.org_keys.clone(),
            folder_names,
            resume: resume.cloned(),
        })
    }

    pub fn apply_token_update(&mut self, updated_access_token: Option<SecretString>) {
        if let (Some(inner), Some(token)) = (self.unlocked.as_mut(), updated_access_token) {
            inner.access_token = token;
        }
    }

    pub fn apply_upserted_cipher(
        &mut self,
        mut mutation: VaultCipherMutation,
        updated_access_token: Option<SecretString>,
    ) -> Option<VaultLoginItem> {
        let inner = self.unlocked.as_mut()?;
        if let Some(token) = updated_access_token {
            inner.access_token = token;
        }
        let item = mutation.item.clone();
        let raw = std::mem::replace(&mut mutation.raw_cipher, serde_json::Value::Null);
        if let Some(existing_raw) = inner.raw_ciphers.insert(item.cipher_id.clone(), raw) {
            let mut old = existing_raw;
            zeroize_json_value(&mut old);
        }
        if let Some(slot) = inner
            .items
            .iter_mut()
            .find(|existing| existing.cipher_id == item.cipher_id)
        {
            *slot = item.clone();
        } else {
            inner.items.push(item.clone());
        }
        Some(item)
    }

    pub fn apply_deleted_cipher(
        &mut self,
        cipher_id: &str,
        updated_access_token: Option<SecretString>,
    ) -> bool {
        let Some(inner) = self.unlocked.as_mut() else {
            return false;
        };
        if let Some(token) = updated_access_token {
            inner.access_token = token;
        }
        let before = inner.items.len();
        inner.items.retain(|i| i.cipher_id != cipher_id);
        if let Some(mut raw) = inner.raw_ciphers.remove(cipher_id) {
            zeroize_json_value(&mut raw);
        }
        inner.items.len() != before
    }

    pub fn apply_resync_snapshot(
        &mut self,
        mut snapshot: VaultSyncSnapshot,
        updated_access_token: Option<SecretString>,
    ) -> Option<usize> {
        let inner = self.unlocked.as_mut()?;
        if let Some(token) = updated_access_token {
            inner.access_token = token;
        }
        for (mut k, mut v) in inner.org_keys.drain() {
            k.zeroize();
            v.zeroize();
        }
        inner.folders.zeroize();
        inner.items.zeroize();
        for (mut k, mut v) in inner.raw_ciphers.drain() {
            k.zeroize();
            zeroize_json_value(&mut v);
        }
        inner.org_keys = std::mem::take(&mut snapshot.org_keys);
        inner.folders = std::mem::take(&mut snapshot.folders);
        inner.items = std::mem::take(&mut snapshot.items);
        inner.raw_ciphers = std::mem::take(&mut snapshot.raw_ciphers);
        Some(inner.items.len())
    }

    pub fn create_login_cipher(
        &mut self,
        client: &VaultwardenClient,
        input: &LoginCipherInput,
        resume: Option<&VaultSessionResumeMaterial>,
    ) -> VaultApiOutcome<VaultLoginItem> {
        let ctx = match self.session_context(resume) {
            Ok(c) => c,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };
        let outcome = client.create_login_cipher(&ctx, input);
        let updated_token_clone = outcome.updated_access_token.clone();
        self.apply_token_update(outcome.updated_access_token);
        let result = outcome.result.map(|mutation| {
            self.apply_upserted_cipher(mutation, None)
                .expect("vault remained unlocked during synchronous create")
        });
        VaultApiOutcome {
            result,
            updated_access_token: updated_token_clone,
            updated_resume: outcome.updated_resume,
        }
    }

    pub fn update_login_cipher(
        &mut self,
        client: &VaultwardenClient,
        cipher_id: &str,
        input: &LoginCipherInput,
        resume: Option<&VaultSessionResumeMaterial>,
    ) -> VaultApiOutcome<VaultLoginItem> {
        let ctx = match self.session_context(resume) {
            Ok(c) => c,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };
        let fallback = self.raw_cipher_clone(cipher_id);
        let outcome = client.update_login_cipher(&ctx, cipher_id, input, fallback.as_ref());
        let updated_token_clone = outcome.updated_access_token.clone();
        self.apply_token_update(outcome.updated_access_token);
        let result = outcome.result.map(|mutation| {
            self.apply_upserted_cipher(mutation, None)
                .expect("vault remained unlocked during synchronous update")
        });
        VaultApiOutcome {
            result,
            updated_access_token: updated_token_clone,
            updated_resume: outcome.updated_resume,
        }
    }

    pub fn delete_cipher_to_trash(
        &mut self,
        client: &VaultwardenClient,
        cipher_id: &str,
        resume: Option<&VaultSessionResumeMaterial>,
    ) -> VaultApiOutcome<()> {
        let ctx = match self.session_context(resume) {
            Ok(c) => c,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };
        let outcome = client.delete_cipher_to_trash(&ctx, cipher_id);
        let updated_token_clone = outcome.updated_access_token.clone();
        self.apply_token_update(outcome.updated_access_token);
        let result = outcome.result.map(|id| {
            self.apply_deleted_cipher(&id, None);
        });
        VaultApiOutcome {
            result,
            updated_access_token: updated_token_clone,
            updated_resume: outcome.updated_resume,
        }
    }

    pub fn resync(
        &mut self,
        client: &VaultwardenClient,
        resume: Option<&VaultSessionResumeMaterial>,
    ) -> VaultApiOutcome<usize> {
        let ctx = match self.session_context(resume) {
            Ok(c) => c,
            Err(err) => {
                return VaultApiOutcome {
                    result: Err(err),
                    updated_access_token: None,
                    updated_resume: None,
                };
            }
        };
        let outcome = client.resync_vault(&ctx);
        let updated_token_clone = outcome.updated_access_token.clone();
        self.apply_token_update(outcome.updated_access_token);
        let result = outcome.result.map(|snapshot| {
            self.apply_resync_snapshot(snapshot, None)
                .expect("vault remained unlocked during synchronous resync")
        });
        VaultApiOutcome {
            result,
            updated_access_token: updated_token_clone,
            updated_resume: outcome.updated_resume,
        }
    }

    pub fn unlock(
        &mut self,
        client: &VaultwardenClient,
        email: &str,
        master_password: impl Into<Zeroizing<String>>,
        two_factor_code: Option<&str>,
    ) -> Result<usize, VaultError> {
        let master_password = master_password.into();
        let email_lower = email.trim().to_lowercase();
        if email_lower.is_empty() || master_password.is_empty() {
            return Err(VaultError::InvalidInput(
                "email and master password are required".into(),
            ));
        }

        let prelogin_kdf = client.prelogin(&email_lower)?;
        let master_key = derive_master_key(&master_password, &email_lower, prelogin_kdf)?;
        let pw_hash = derive_master_password_hash(&master_key, &master_password);

        let mut token = client.authenticate_token(&email_lower, &pw_hash, two_factor_code)?;
        let (payload, raw_ciphers) = client.fetch_sync_with_raw(&token.access_token)?;

        let effective_kdf = resolve_effective_kdf(prelogin_kdf, &token, &payload.profile)?;
        let profile_email_lower = payload.profile.email.trim().to_lowercase();

        let effective_master =
            if effective_kdf == prelogin_kdf && profile_email_lower == email_lower {
                master_key
            } else {
                derive_master_key(&master_password, &profile_email_lower, effective_kdf)?
            };
        let (user_key, encrypted_key) =
            unlock_user_key(&payload, token.key.as_deref(), &effective_master)?;
        let mut snapshot = decrypt_full_sync_snapshot(
            &payload,
            &user_key,
            raw_ciphers,
            DecryptionMode::BestEffort,
        )?;
        let count = snapshot.items.len();
        self.lock();
        self.resume = token
            .refresh_token
            .take()
            .filter(|t| !t.is_empty())
            .map(|value| VaultSessionResumeMaterial {
                server_url: client.server_url.clone(),
                email_lower: email_lower.clone(),
                device_id: client.device_id.clone(),
                refresh_token: SecretString::new(value),
                encrypted_key_sha256: Some(hex_sha256(encrypted_key.as_bytes())),
                user_key_sha256: hex_sha256(&user_key.to_encoded_bytes()),
                user_key: user_key.clone(),
            });
        self.unlocked = Some(UnlockedVault {
            server_url: client.server_url().to_owned(),
            email: email_lower,
            access_token: SecretString::new(std::mem::take(&mut token.access_token)),
            user_key,
            org_keys: std::mem::take(&mut snapshot.org_keys),
            folders: std::mem::take(&mut snapshot.folders),
            items: std::mem::take(&mut snapshot.items),
            raw_ciphers: std::mem::take(&mut snapshot.raw_ciphers),
        });
        Ok(count)
    }

    pub fn unlock_from_sync_payload(
        &mut self,
        server_url: &str,
        payload: &SyncPayload,
        fallback_key: Option<&str>,
        master_password: impl Into<Zeroizing<String>>,
        kdf: KdfConfig,
    ) -> Result<usize, VaultError> {
        let master_password = master_password.into();
        let clean_server = VaultwardenClient::validate_server_url(server_url)?;
        let master_key = derive_master_key(&master_password, &payload.profile.email, kdf)?;
        let (user_key, _) = unlock_user_key(payload, fallback_key, &master_key)?;
        let raw_ciphers = build_raw_ciphers_from_sync_payload(payload);
        let mut snapshot = decrypt_full_sync_snapshot(
            payload,
            &user_key,
            raw_ciphers,
            DecryptionMode::BestEffort,
        )?;
        let count = snapshot.items.len();
        self.lock();
        self.unlocked = Some(UnlockedVault {
            server_url: clean_server,
            email: payload.profile.email.trim().to_lowercase(),
            access_token: SecretString::new(String::new()),
            user_key,
            org_keys: std::mem::take(&mut snapshot.org_keys),
            folders: std::mem::take(&mut snapshot.folders),
            items: std::mem::take(&mut snapshot.items),
            raw_ciphers: std::mem::take(&mut snapshot.raw_ciphers),
        });
        Ok(count)
    }

    pub fn take_resume_material(&mut self) -> Option<VaultSessionResumeMaterial> {
        self.resume.take()
    }
    pub fn lock(&mut self) {
        self.resume = None;
        if let Some(mut inner) = self.unlocked.take() {
            inner.zeroize();
        }
    }

    pub fn candidates_for_url(
        &self,
        tab_url: &str,
        preferred_folder: Option<&str>,
    ) -> Result<Vec<MatchedVaultItem<'_>>, VaultError> {
        let inner = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let clean_pref = preferred_folder.map(str::trim).filter(|s| !s.is_empty());

        let mut matched: Vec<MatchedVaultItem<'_>> = inner
            .items
            .iter()
            .filter_map(|item| {
                let match_kind = best_item_match_for_url(item, tab_url)?;
                let preferred_folder_matched = clean_pref.is_some_and(|pf| {
                    item.folder_name
                        .as_deref()
                        .is_some_and(|item_f| item_f == pf)
                });
                Some(MatchedVaultItem {
                    item,
                    match_kind,
                    preferred_folder_matched,
                })
            })
            .collect();

        matched.sort_by(|a, b| {
            b.preferred_folder_matched
                .cmp(&a.preferred_folder_matched)
                .then_with(|| a.match_kind.cmp(&b.match_kind))
                .then_with(|| a.item.name.to_lowercase().cmp(&b.item.name.to_lowercase()))
                .then_with(|| a.item.cipher_id.cmp(&b.item.cipher_id))
        });

        Ok(matched)
    }

    pub fn verify_autofill_target(
        &self,
        cipher_id: &str,
        current_webview_url: &str,
    ) -> Result<&VaultLoginItem, VaultError> {
        let inner = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let item = inner
            .items
            .iter()
            .find(|i| i.cipher_id == cipher_id)
            .ok_or_else(|| VaultError::ItemNotFound(cipher_id.to_owned()))?;
        if best_item_match_for_url(item, current_webview_url).is_none() {
            return Err(VaultError::OriginMismatch);
        }
        Ok(item)
    }

    pub fn mcp_candidates_for_url(
        &self,
        tab_url: &str,
        preferred_folder: Option<&str>,
        allowed_folders: &[String],
    ) -> Result<Vec<McpLoginCandidateSummary>, VaultError> {
        let matched = self.candidates_for_url(tab_url, preferred_folder)?;
        Ok(matched
            .into_iter()
            .filter(|m| is_item_allowed_for_mcp(m.item, allowed_folders))
            .map(|m| McpLoginCandidateSummary {
                cipher_id: m.item.cipher_id.clone(),
                name: m.item.name.clone(),
                username: m
                    .item
                    .username
                    .as_ref()
                    .map(|u| u.expose_secret().to_owned()),
                folder_name: m
                    .item
                    .folder_name
                    .as_deref()
                    .map_or_default(str::trim)
                    .to_owned(),
                has_password: m.item.password.is_some(),
                has_totp: m.item.totp_seed.is_some(),
                match_kind: m.match_kind.as_str().to_owned(),
                preferred_folder_matched: m.preferred_folder_matched,
            })
            .collect())
    }

    pub fn verify_mcp_autofill_target(
        &self,
        cipher_id: Option<&str>,
        current_webview_url: &str,
        preferred_folder: Option<&str>,
        allowed_folders: &[String],
    ) -> Result<&VaultLoginItem, VaultError> {
        if let Some(id) = cipher_id {
            let item = self.verify_autofill_target(id, current_webview_url)?;
            if !is_item_allowed_for_mcp(item, allowed_folders) {
                return Err(VaultError::McpFolderNotAllowed);
            }
            return Ok(item);
        }

        let matched = self.candidates_for_url(current_webview_url, preferred_folder)?;
        if matched.is_empty() {
            return Err(VaultError::ItemNotFound(current_webview_url.to_owned()));
        }
        matched
            .into_iter()
            .find(|m| is_item_allowed_for_mcp(m.item, allowed_folders))
            .map(|m| m.item)
            .ok_or(VaultError::McpFolderNotAllowed)
    }
}

impl Drop for VaultwardenVault {
    fn drop(&mut self) {
        self.lock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl VaultSessionResumeMaterial {
        pub(crate) fn test_resume(device_id: Uuid) -> Self {
            Self {
                server_url: BITWARDEN_US_VAULT_URL.into(),
                email_lower: "alice@example.com".into(),
                device_id: device_id.to_string(),
                refresh_token: SecretString::new("refresh-secret"),
                encrypted_key_sha256: None,
                user_key: SymmetricKey::aes256_cbc([1; 32]),
                user_key_sha256: "72cd6e8422c407fb6d098690f1130b7ded7ec2f7f5e1d30bd9d521f015363793"
                    .into(),
            }
        }

        pub(crate) fn flip_user_key_bit(&mut self) {
            let mut bytes = self.user_key.to_encoded_bytes();
            bytes[0] ^= 1;
            self.user_key = SymmetricKey::from_bytes(&bytes).unwrap();
        }
    }

    #[test]
    fn opens_independent_ssk1_fixture() {
        // Python cryptography HKDF-SHA256 (no salt, v1 info), AESGCM with SSK1 || UUID as AAD.
        let blob = B64.decode(concat!(
            "U1NLMQABAgMEBQYHCAkKC29OcUn3CrmzhLzGiLtpxJaCn1twgIutpox7aN0l9f93klm0Rd5IIOFqQahWmqCB7ePP",
            "CQWTMY1ACKoRfaLaEC4QNCH5IK/iH5r4mT3skSrOoo7sUrhL4Y4hHPQRGnykTJm138sK2pBqXQWZiELZ3VoYxcGq",
            "fB8XW0iAC7D9jUoGz7JMvB3A7/OwcZHUZOFglFuzXxO/9mc44AqPvPCkd57And1yeBYv6ryCl2tdTJQWkww0d0Tk",
            "jwimH81d5rhoONyi/fuqRyr4cU3HsIqk+f+FZ1pNowaalZ5Rq1B2rq2k1WcdZqxzfSldjdt1PxpiYFLl+e2jHE0e",
            "AaV0db4CQvEjCoyroX350hsErVFmNseHsMoCCCTttPUUmP5nZg/FnRlSSpToUXHYaob/SFXo",
        )).unwrap();
        let device = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let resume = VaultSessionResumeMaterial::open_for_device(&blob, &device).unwrap();
        assert_eq!(resume.refresh_token.expose_secret(), "v1-test");
        assert_eq!(
            *resume.user_key.to_encoded_bytes(),
            (0..32).collect::<Vec<u8>>()
        );
    }

    #[test]
    fn sealed_session_authenticates_version_device_nonce_payload_and_tag() {
        let resume = VaultSessionResumeMaterial::test_resume(Uuid::new_v4());
        let mac = [0x11; 16];
        let bytes = resume.to_bytes().unwrap();
        let blob = resume.seal_for_device(&mac).unwrap();
        assert_eq!(&blob[..4], b"SSK1");
        assert_eq!(blob.len(), 4 + 12 + bytes.len() + 16);
        assert_ne!(&blob[4..16], &resume.seal_for_device(&mac).unwrap()[4..16]);
        let opened = VaultSessionResumeMaterial::open_for_device(&blob, &mac).unwrap();
        assert_eq!(opened.to_bytes().unwrap(), bytes);
        let reject = |blob: &[u8], device: &[u8; 16]| {
            assert_eq!(
                VaultSessionResumeMaterial::open_for_device(blob, device).unwrap_err(),
                VaultError::SessionExpired
            );
        };
        let mut other = mac;
        other[15] ^= 1;
        reject(&blob, &other);
        reject(&bytes, &mac);
        for len in [0, 3, 4, 15, 16, 31, blob.len() - 1] {
            reject(&blob[..len], &mac);
        }
        for offset in [3, 4, 15, 16, blob.len() - 17, blob.len() - 1] {
            let mut damaged = blob.clone();
            damaged[offset] ^= 1;
            reject(&damaged, &mac);
        }
    }

    fn decode_hex(hex_str: &str) -> Vec<u8> {
        assert_eq!(hex_str.len() % 2, 0, "even hex length");
        (0..hex_str.len())
            .step_by(2)
            .map(|idx| u8::from_str_radix(&hex_str[idx..idx + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn verifies_c2sp_xaes_256_gcm_test_vectors_and_rejects_tampering() {
        let nonce: &[u8; 24] = b"ABCDEFGHIJKLMNOPQRSTUVWX";
        let plaintext = b"XAES-256-GCM";

        // C2SP Vector 1: MSB_1(L) = 0
        let k1 = [0x01_u8; 32];
        let expected_ct1 = decode_hex("ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271");
        let ct1 = xaes_256_gcm_encrypt(&k1, nonce, plaintext, b"").unwrap();
        assert_eq!(ct1, expected_ct1, "C2SP vector 1 (MSB_1(L)=0) ciphertext");
        assert_eq!(
            &*xaes_256_gcm_decrypt(&k1, nonce, &expected_ct1, b"").unwrap(),
            plaintext,
            "C2SP vector 1 decrypts accurately"
        );

        // C2SP Vector 2: MSB_1(L) = 1
        let k2 = [0x03_u8; 32];
        let aad2 = b"c2sp.org/XAES-256-GCM";
        let expected_ct2 = decode_hex("986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d");
        let ct2 = xaes_256_gcm_encrypt(&k2, nonce, plaintext, aad2).unwrap();
        assert_eq!(ct2, expected_ct2, "C2SP vector 2 (MSB_1(L)=1) ciphertext");
        assert_eq!(
            &*xaes_256_gcm_decrypt(&k2, nonce, &expected_ct2, aad2).unwrap(),
            plaintext,
            "C2SP vector 2 decrypts accurately"
        );

        // Tampered AAD, nonce, and ciphertext must fail authentication.
        assert!(
            xaes_256_gcm_decrypt(&k2, nonce, &expected_ct2, b"wrong-aad").is_err(),
            "modified AAD must fail XAES-256-GCM authentication"
        );
        let mut wrong_nonce = *nonce;
        wrong_nonce[0] ^= 1;
        assert!(
            xaes_256_gcm_decrypt(&k2, &wrong_nonce, &expected_ct2, aad2).is_err(),
            "modified nonce must fail XAES-256-GCM authentication"
        );
        let mut tampered_ct = expected_ct2;
        tampered_ct[0] ^= 1;
        assert!(
            xaes_256_gcm_decrypt(&k2, nonce, &tampered_ct, aad2).is_err(),
            "modified ciphertext must fail XAES-256-GCM authentication"
        );
    }

    #[test]
    fn decrypts_v2_cose_keys_and_type7_cose_encrypt0_across_all_four_algorithms() {
        const UPSTREAM_PADDED_XAES_KEY: &str = "pQEEAlAAAQIDBAUGBwgJCgsMDQ4PAzoAARF5BIIDBCBYIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAQ==";
        const UPSTREAM_PADDED_XCHACHA_KEY: &str = "pQEEAlDib+JxbqMBlcd3KTUesbufAzoAARFvBIQDBAUGIFggt79surJXmqhPhYuuqi9ZyPfieebmtw2OsmN5SDrb4yUB";
        const UPSTREAM_XCHACHA_ENCRYPT0: &[u8] = &[
            131, 88, 28, 163, 1, 58, 0, 1, 17, 111, 3, 24, 42, 4, 80, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,
            10, 11, 12, 13, 14, 15, 161, 5, 88, 24, 78, 20, 28, 157, 180, 246, 131, 220, 82, 104,
            72, 73, 75, 43, 69, 139, 216, 167, 145, 220, 67, 168, 144, 173, 88, 35, 127, 234, 194,
            83, 189, 172, 65, 29, 156, 73, 98, 87, 231, 87, 129, 15, 235, 127, 125, 97, 211, 51,
            212, 211, 2, 13, 36, 123, 53, 12, 31, 191, 40, 13, 175,
        ];
        const UPSTREAM_CBC_HMAC_COSE_ENC_STRING: &str = "7.g1g/owE6AAERegN4I2FwcGxpY2F0aW9uL3guYml0d2FyZGVuLnV0ZjgtcGFkZGVkBFCsTs/7Lgh6WRgNHdGZULjpoQVQXYJbsJat2eG+9CcclU7mqVhwKiZITE/+y7LqmpX+A+QS7iZ3Ng/0/+zZnW/TFQ//5t5qnJl6p0GV3t804h4rSfwEGtXvI27//Uaup0KEq+XU8kwx5m4VSq8JarD48spPgxlrmpLncTpFgIh+Z6YDPc300PsAbOj+bHT+dSLFH7cRHA==";

        // 1. Upstream padded XAES-256-GCM COSE key vector (`65` bytes)
        let xaes_bytes = B64.decode(UPSTREAM_PADDED_XAES_KEY).unwrap();
        assert!(xaes_bytes.len() >= 65, "padded COSE key is >= 65 bytes");
        let xaes_key = SymmetricKey::from_bytes(&xaes_bytes).unwrap();
        for sample in ["", "short-secret", &"x".repeat(32), "日本語パスワード🔑"] {
            let enc7 = encrypt_cose_type7_utf8(sample, &[0x42; 24], &xaes_key).unwrap();
            assert!(enc7.starts_with("7."), "type 7 EncString prefix");
            let dec = decrypt_cipher_string(&enc7, &xaes_key).unwrap();
            assert_eq!(
                std::str::from_utf8(&dec).unwrap(),
                sample,
                "XAES-256-GCM type-7 padded UTF-8 round-trip"
            );
        }

        // 2. Upstream XChaCha20-Poly1305 COSE key & CoseEncrypt0 binary vector
        assert!(
            SymmetricKey::from_bytes(&B64.decode(UPSTREAM_PADDED_XCHACHA_KEY).unwrap()).is_ok(),
            "decodes upstream padded XChaCha20-Poly1305 COSE key"
        );
        let xchacha_vec_key = SymmetricKey::xchacha20_poly1305(
            std::array::from_fn(|i| u8::try_from(i).unwrap()),
            std::array::from_fn(|i| u8::try_from(i).unwrap()),
        );
        let xchacha_enc_str = format!("7.{}", B64.encode(UPSTREAM_XCHACHA_ENCRYPT0));
        assert_eq!(
            &*decrypt_cipher_string(&xchacha_enc_str, &xchacha_vec_key).unwrap(),
            b"Message test vector",
            "decrypts upstream XChaCha20-Poly1305 CoseEncrypt0 test vector"
        );

        // 3. A256GCM (IANA alg 3, 12-byte IV) padded COSE key round-trip & AAD verification
        let gcm_key = SymmetricKey::aes256_gcm([0x99; 16], [0x5a; 32]);
        let gcm_padded = gcm_key.to_encoded_bytes();
        assert!(gcm_padded.len() >= 65, "A256GCM padded COSE key >= 65B");
        let gcm_decoded = SymmetricKey::from_bytes(&gcm_padded).unwrap();
        let gcm_enc7 = encrypt_cose_type7_utf8("fips-a256gcm-secret", &[0x21; 12], &gcm_decoded)
            .expect("encrypt A256GCM type 7");
        assert_eq!(
            &*decrypt_cipher_string(&gcm_enc7, &gcm_decoded).unwrap(),
            b"fips-a256gcm-secret",
            "decrypts A256GCM type-7 CoseEncrypt0"
        );
        let wrong_id_gcm = SymmetricKey::aes256_gcm([0x11; 16], [0x5a; 32]);
        assert!(
            decrypt_cipher_string(&gcm_enc7, &wrong_id_gcm).is_err(),
            "mismatched COSE key_id must fail decryption"
        );

        // 4. Upstream AES-256-CBC-HMAC-SHA256-AEAD (-70011) Type 7 EncString test vector
        let cbc_hmac_key = SymmetricKey::aes256_cbc_hmac(
            std::array::from_fn(|i| u8::try_from(i).unwrap()),
            std::array::from_fn(|i| u8::try_from(i + 32).unwrap()),
        );
        let cbc_hmac_cose_bytes = cbc_hmac_key.to_cose_bytes().unwrap();
        let mut cbc_hmac_padded = cbc_hmac_cose_bytes.to_vec();
        pad_bytes(&mut cbc_hmac_padded, 65).unwrap();
        let cbc_hmac_from_cose = SymmetricKey::from_bytes(&cbc_hmac_padded).unwrap();
        assert_eq!(
            std::str::from_utf8(
                &decrypt_cipher_string(UPSTREAM_CBC_HMAC_COSE_ENC_STRING, &cbc_hmac_from_cose)
                    .unwrap()
            )
            .unwrap(),
            "Type 7 AES-256-CBC-HMAC test vector",
            "decrypts upstream AES-256-CBC-HMAC-SHA256-AEAD Type 7 vector with RFC 9679 thumbprint kid"
        );
    }

    fn build_v2_test_ciphers(
        per_cipher_key: &SymmetricKey,
        wrapped_cipher_key: String,
        v2_org_key: &SymmetricKey,
    ) -> Vec<SyncCipher> {
        vec![
            SyncCipher {
                id: "c-v2-personal".into(),
                cipher_type: 1,
                folder_id: Some("f-v2".into()),
                name: Some(
                    encrypt_cose_type7_utf8("Git Portal", &[0x10; 12], per_cipher_key).unwrap(),
                ),
                key: Some(wrapped_cipher_key),
                organization_id: None,
                deleted_date: None,
                login: Some(SyncLogin {
                    username: Some(
                        encrypt_cose_type7_utf8("v2@example.com", &[0x11; 12], per_cipher_key)
                            .unwrap(),
                    ),
                    password: Some(
                        encrypt_cose_type7_utf8("v2-pass-99!", &[0x12; 12], per_cipher_key)
                            .unwrap(),
                    ),
                    totp: None,
                    uris: Some(vec![SyncUri {
                        uri: Some(
                            encrypt_cose_type7_utf8(
                                "https://git.example.com/login",
                                &[0x13; 12],
                                per_cipher_key,
                            )
                            .unwrap(),
                        ),
                        match_mode: None,
                    }]),
                }),
            },
            SyncCipher {
                id: "c-v2-org".into(),
                cipher_type: 1,
                folder_id: None,
                name: Some(
                    encrypt_cose_type7_utf8("Org Dashboard", &[0x20; 24], v2_org_key).unwrap(),
                ),
                key: None,
                organization_id: Some("org-v2".into()),
                deleted_date: None,
                login: Some(SyncLogin {
                    username: Some(
                        encrypt_cose_type7_utf8("admin@org.example", &[0x21; 24], v2_org_key)
                            .unwrap(),
                    ),
                    password: Some(
                        encrypt_cose_type7_utf8("org-v2-secret!", &[0x22; 24], v2_org_key).unwrap(),
                    ),
                    totp: None,
                    uris: Some(vec![SyncUri {
                        uri: Some(
                            encrypt_cose_type7_utf8(
                                "https://dash.example.com/",
                                &[0x23; 24],
                                v2_org_key,
                            )
                            .unwrap(),
                        ),
                        match_mode: None,
                    }]),
                }),
            },
        ]
    }

    #[test]
    fn decrypts_v2_sync_payload_with_account_keys_fallback_and_per_cipher_cose_keys() {
        use rsa::pkcs8::EncodePrivateKey;

        let kdf = KdfConfig::Argon2id {
            iterations: 1,
            memory_mib: 16,
            parallelism: 1,
        };
        let email = "v2user@example.com";
        let master_pw = "v2-cose-master-password";
        let master_key = derive_master_key(master_pw, email, kdf).unwrap();
        let stretched = stretch_master_key(&master_key);

        let v2_user_key = SymmetricKey::xaes256_gcm([0xab; 16], [0xcd; 32]);
        let enc_user_key =
            encrypt_type2(&v2_user_key.to_encoded_bytes(), &[0x01; 16], &stretched).unwrap();

        let mut rng = rand::rng();
        let rsa_priv = PrivateKey::new(&mut rng, 2048).unwrap();
        let rsa_pub = rsa_priv.to_public_key();
        let rsa_der = rsa_priv.to_pkcs8_der().unwrap();
        let wrapped_priv =
            encrypt_cose_type7_bytes(rsa_der.as_bytes(), false, &[0x02; 24], &v2_user_key).unwrap();

        let v2_org_key = SymmetricKey::xaes256_gcm([0x33; 16], [0x44; 32]);
        let rsa_org_ct = rsa_pub
            .encrypt(
                &mut rng,
                Oaep::<Sha1>::new(),
                &v2_org_key.to_encoded_bytes(),
            )
            .unwrap();
        let enc_org_key = format!("4.{}", B64.encode(rsa_org_ct));

        let per_cipher_key = SymmetricKey::aes256_gcm([0x77; 16], [0x88; 32]);
        let raw_cose_cipher_key = per_cipher_key.to_cose_bytes().unwrap();
        let wrapped_cipher_key =
            encrypt_cose_type7_bytes(&raw_cose_cipher_key, true, &[0x03; 24], &v2_user_key)
                .unwrap();

        let payload = SyncPayload {
            profile: SyncProfile {
                id: Some("u-v2".into()),
                email: email.into(),
                key: Some(enc_user_key),
                private_key: None,
                account_keys: Some(SyncAccountKeys {
                    encrypted_private_key: None,
                    public_key_encryption_key_pair: Some(SyncPublicKeyEncryptionKeyPair {
                        wrapped_private_key: Some(wrapped_priv),
                    }),
                }),
                organizations: vec![SyncOrganization {
                    id: "org-v2".into(),
                    key: Some(enc_org_key),
                }],
                kdf: Some(1),
                kdf_iterations: Some(1),
                kdf_memory: Some(16),
                kdf_parallelism: Some(1),
            },
            folders: vec![SyncFolder {
                id: "f-v2".into(),
                name: Some(
                    encrypt_cose_type7_utf8("Engineering", &[0x04; 24], &v2_user_key).unwrap(),
                ),
            }],
            ciphers: build_v2_test_ciphers(&per_cipher_key, wrapped_cipher_key, &v2_org_key),
        };

        let items = decrypt_sync_payload(&payload, None, master_pw, kdf).unwrap();
        let resume = VaultSessionResumeMaterial {
            server_url: BITWARDEN_US_VAULT_URL.into(),
            email_lower: email.into(),
            device_id: Uuid::new_v4().to_string(),
            refresh_token: SecretString::new("test-refresh"),
            encrypted_key_sha256: None,
            user_key_sha256: hex_sha256(&v2_user_key.to_encoded_bytes()),
            user_key: v2_user_key,
        };
        let restored = VaultSessionResumeMaterial::from_bytes(&resume.to_bytes().unwrap()).unwrap();
        assert_eq!(
            verify_and_decrypt_with_user_key(&payload, &restored.user_key).unwrap(),
            items,
            "restored COSE key unlocks both personal and organization items"
        );
        assert_eq!(
            items.len(),
            2,
            "both V2 personal and V2 org ciphers decrypted"
        );
        assert_eq!(items[0].folder_name.as_deref(), Some("Engineering"));
        assert_eq!(
            items[0].password.as_ref().map(SecretString::expose_secret),
            Some("v2-pass-99!")
        );
        assert_eq!(
            items[1].password.as_ref().map(SecretString::expose_secret),
            Some("org-v2-secret!")
        );
    }

    #[test]
    fn classifies_connect_token_errors_into_distinct_variants_and_japanese_messages() {
        let tfa = parse_token_error_response(
            400,
            r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"],"TwoFactorProviders2":{"0":null}}"#,
            false,
        );
        assert_eq!(tfa, VaultError::TwoFactorRequired, "2FA prompt recognized");

        let bad_tfa = parse_token_error_response(
            400,
            r#"{"error":"invalid_grant","ErrorModel":{"Message":"Invalid token.","Object":"error"}}"#,
            true,
        );
        assert!(
            matches!(bad_tfa, VaultError::Unauthorized(_)),
            "wrong 2FA code classified as Unauthorized"
        );
        assert!(
            bad_tfa.user_facing_message().contains("二要素認証"),
            "wrong 2FA message mentions 2FA in Japanese: {}",
            bad_tfa.user_facing_message()
        );

        let missing_ver = parse_token_error_response(
            400,
            r#"{"error":"version_header_missing","error_description":"No client version header found, required to prevent encryption errors. Please confirm your client is supplying the header: \"Bitwarden-Client-Version\""}"#,
            false,
        );
        assert!(
            matches!(missing_ver, VaultError::ClientVersionRejected(_)),
            "version_header_missing must NOT be collapsed into wrong password"
        );
        assert!(
            missing_ver
                .user_facing_message()
                .contains("クライアントバージョン"),
            "client version error message in Japanese"
        );

        let old_ver = parse_token_error_response(
            400,
            r#"{"error":"invalid_client_version","error_description":"Please update your app to continue using Bitwarden"}"#,
            false,
        );
        assert!(
            matches!(old_ver, VaultError::ClientVersionRejected(_)),
            "invalid_client_version classified as ClientVersionRejected"
        );

        let bad_pw = parse_token_error_response(
            400,
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password","ErrorModel":{"Message":"Username or password is incorrect. Try again.","Object":"error"}}"#,
            false,
        );
        assert!(
            matches!(bad_pw, VaultError::Unauthorized(_)),
            "invalid_username_or_password classified as Unauthorized"
        );
        assert!(
            bad_pw
                .user_facing_message()
                .contains("メールアドレスまたはマスターパスワード"),
            "wrong credentials message in Japanese"
        );

        let new_dev = parse_token_error_response(
            400,
            r#"{"error":"device_error","error_description":"New device verification required"}"#,
            false,
        );
        assert!(
            matches!(new_dev, VaultError::DeviceVerificationRequired(_)),
            "new device verification classified distinctly"
        );

        let rate_lim = parse_token_error_response(
            429,
            r#"{"message":"Too many requests. Try again later."}"#,
            false,
        );
        assert!(
            matches!(rate_lim, VaultError::RateLimited(_)),
            "HTTP 429 classified as RateLimited"
        );
    }

    #[test]
    fn handles_corrupted_ciphertexts_and_dos_kdf_bounds_without_panicking() {
        assert!(
            KdfConfig::from_params(Some(0), Some(0), None, None).is_err(),
            "zero PBKDF2 iterations rejected"
        );
        assert!(
            KdfConfig::from_params(Some(0), Some(50_000_000), None, None).is_err(),
            "excessive PBKDF2 iterations rejected"
        );
        assert!(
            KdfConfig::from_params(Some(1), Some(3), Some(4096), Some(4)).is_err(),
            "excessive Argon2id memory rejected"
        );
        assert!(
            KdfConfig::from_params(Some(9), None, None, None).is_err(),
            "unknown KDF type rejected"
        );

        let key = SymmetricKey::aes256_cbc_hmac([0xaa; 32], [0xbb; 32]);
        let valid = encrypt_type2(b"top-secret", &[0x11; 16], &key).unwrap();
        assert_eq!(
            &*decrypt_cipher_string(&valid, &key).unwrap(),
            b"top-secret",
            "round-trips valid type-2 cipher string"
        );

        let mut tampered = valid.clone();
        tampered.pop();
        tampered.push(if valid.ends_with('A') { 'B' } else { 'A' });
        assert!(
            decrypt_cipher_string(&tampered, &key).is_err(),
            "tampered HMAC must be rejected"
        );

        for malformed in [
            "",
            "malformed-no-dot",
            "2.only-one-part",
            "2.bad_b64!|bad_b64!|bad_b64!",
            "7.a|b",
            "7.bad_b64!",
            "99.a|b|c",
        ] {
            assert!(
                decrypt_cipher_string(malformed, &key).is_err(),
                "malformed cipher string must return Err without panic: {malformed}"
            );
        }
    }

    #[test]
    fn enforces_origin_port_psl_and_downgrade_boundaries() {
        let make_uri = |url: &str, mode: UriMatchMode| VaultLoginUri {
            raw_url: sanitize_external_http_url(url).unwrap(),
            origin: WebOrigin::from_url_str(url).unwrap(),
            match_mode: mode,
        };

        let https_app = make_uri("https://login.example.co.jp/auth", UriMatchMode::Default);
        assert_eq!(
            match_url_against_uri("https://login.example.co.jp/profile", &https_app),
            Some(OriginMatchKind::ExactOrigin),
            "same scheme/host/port matches ExactOrigin"
        );
        assert_eq!(
            match_url_against_uri("https://console.example.co.jp/", &https_app),
            Some(OriginMatchKind::RegistrableDomain),
            "sibling subdomain under same eTLD+1 matches RegistrableDomain"
        );
        assert_eq!(
            match_url_against_uri("http://login.example.co.jp/auth", &https_app),
            None,
            "HTTPS credential must never match HTTP downgrade page"
        );
        assert_eq!(
            match_url_against_uri("https://other.co.jp/", &https_app),
            None,
            "different eTLD+1 under public suffix co.jp must not match"
        );

        let gh_alice = make_uri("https://alice.github.io/app", UriMatchMode::Default);
        assert_eq!(
            match_url_against_uri("https://bob.github.io/app", &gh_alice),
            None,
            "different tenants on github.io must never share credentials"
        );

        let local_3000 = make_uri("http://localhost:3000/", UriMatchMode::Default);
        assert_eq!(
            match_url_against_uri("http://localhost:3000/admin", &local_3000),
            Some(OriginMatchKind::ExactOrigin),
            "same localhost port matches"
        );
        assert_eq!(
            match_url_against_uri("http://localhost:8080/admin", &local_3000),
            None,
            "different localhost ports must remain isolated"
        );

        let host_only = make_uri("https://id.example.com/", UriMatchMode::Host);
        assert_eq!(
            match_url_against_uri("https://app.example.com/", &host_only),
            None,
            "Host match mode disables sibling subdomain matching"
        );
        let never_uri = make_uri("https://id.example.com/", UriMatchMode::Never);
        assert_eq!(
            match_url_against_uri("https://id.example.com/", &never_uri),
            None,
            "Never match mode never offers autofill"
        );

        let legacy_http = make_uri("http://legacy.example.com/login", UriMatchMode::Default);
        assert_eq!(
            match_url_against_uri("https://legacy.example.com/account", &legacy_http),
            Some(OriginMatchKind::SameHost),
            "HTTP to HTTPS upgrade on same host is permitted"
        );
        let prefix_uri = make_uri("https://portal.example.com/app/", UriMatchMode::StartsWith);
        assert_eq!(
            match_url_against_uri("https://portal.example.com/app/dashboard", &prefix_uri),
            Some(OriginMatchKind::ExactOrigin),
            "StartsWith matches matching path prefix on same origin"
        );
        assert_eq!(
            match_url_against_uri("https://portal.example.com/other", &prefix_uri),
            None,
            "StartsWith rejects different path on same origin"
        );
        let exact_uri = make_uri("https://portal.example.com/login", UriMatchMode::Exact);
        assert_eq!(
            match_url_against_uri("https://portal.example.com/login", &exact_uri),
            Some(OriginMatchKind::ExactOrigin),
            "Exact matches identical normalized URL"
        );
        assert_eq!(
            match_url_against_uri("https://portal.example.com/login?step=2", &exact_uri),
            None,
            "Exact rejects extra query string"
        );
    }

    #[test]
    fn decrypts_legacy_type0_symmetric_and_type3_rsa_oaep_sha256() {
        use rsa::pkcs8::EncodePrivateKey;

        let key = SymmetricKey::aes256_cbc([0x3c; 32]);
        let iv = [0x07_u8; 16];
        let ct = Encryptor::<Aes256>::new((&[0x3c_u8; 32]).into(), (&iv).into())
            .encrypt_padded_vec::<Pkcs7>(b"legacy-vault-secret");
        let type0 = format!("0.{}|{}", B64.encode(iv), B64.encode(ct));
        assert_eq!(
            &*decrypt_cipher_string(&type0, &key).unwrap(),
            b"legacy-vault-secret",
            "decrypts legacy type-0 AES-256-CBC cipher string"
        );

        let mut rng = rand::rng();
        let priv_key = PrivateKey::new(&mut rng, 2048).unwrap();
        let pub_key = priv_key.to_public_key();
        let _ = priv_key.to_pkcs8_der().unwrap();
        let rsa_ct = pub_key
            .encrypt(&mut rng, Oaep::<Sha256>::new(), b"org-key-material")
            .unwrap();
        let type3 = format!("3.{}", B64.encode(rsa_ct));
        assert_eq!(
            &*decrypt_rsa_cipher_string(&type3, &priv_key).unwrap(),
            b"org-key-material",
            "decrypts type-3 RSA-OAEP-SHA256 cipher string"
        );
    }

    #[test]
    fn ingests_schemeless_login_uris_while_rejecting_schemes_and_search_words() {
        let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 1_000 };
        let email = "alice@example.com";
        let password = "correct-horse-battery";
        let master_key = derive_master_key(password, email, kdf).unwrap();
        let stretched = stretch_master_key(&master_key);

        let user_key = SymmetricKey::aes256_cbc_hmac([0x44; 32], [0x55; 32]);
        let enc_user_key =
            encrypt_type2(&user_key.to_encoded_bytes(), &[0x01; 16], &stretched).unwrap();

        let raw_uris = [
            "example.co.jp/login",
            "localhost:3000/dashboard",
            "127.0.0.1:8080",
            "a.service.localhost./auth",
            "javascript:alert(1)",
            "javascript:8080",
            "starstream",
            "bank login page",
            "androidapp://com.bitwarden.mobile",
        ];
        let sync_uris: Vec<SyncUri> = raw_uris
            .iter()
            .enumerate()
            .map(|(idx, u)| SyncUri {
                uri: Some(
                    encrypt_type2(
                        u.as_bytes(),
                        &[u8::try_from(idx + 10).unwrap(); 16],
                        &user_key,
                    )
                    .unwrap(),
                ),
                match_mode: None,
            })
            .collect();

        let payload = SyncPayload {
            profile: SyncProfile {
                id: Some("u1".into()),
                email: email.into(),
                key: Some(enc_user_key),
                private_key: None,
                account_keys: None,
                organizations: Vec::new(),
                kdf: None,
                kdf_iterations: None,
                kdf_memory: None,
                kdf_parallelism: None,
            },
            folders: Vec::new(),
            ciphers: vec![SyncCipher {
                id: "c1".into(),
                cipher_type: 1,
                folder_id: None,
                name: Some(encrypt_type2(b"Schemeless Test", &[0x02; 16], &user_key).unwrap()),
                key: None,
                organization_id: None,
                deleted_date: None,
                login: Some(SyncLogin {
                    username: None,
                    password: None,
                    totp: None,
                    uris: Some(sync_uris),
                }),
            }],
        };

        let items = decrypt_sync_payload(&payload, None, password, kdf).unwrap();
        assert_eq!(items.len(), 1, "cipher decrypted");
        let extracted: Vec<&str> = items[0].uris.iter().map(|u| u.raw_url.as_str()).collect();
        assert_eq!(
            extracted,
            vec![
                "https://example.co.jp/login",
                "http://localhost:3000/dashboard",
                "http://127.0.0.1:8080/",
                "http://a.service.localhost/auth",
            ],
            "schemeless domain/loopback URIs normalize cleanly while schemes and search terms are rejected"
        );

        let localhost_a = &items[0].uris[3];
        assert_eq!(
            match_url_against_uri("https://b.service.localhost./auth", localhost_a),
            None,
            "a.service.localhost. must never match b.service.localhost."
        );
    }

    #[test]
    fn resolves_effective_kdf_atomically_without_clobbering_prelogin_or_mixing_fields() {
        let prelogin_argon = KdfConfig::Argon2id {
            iterations: 3,
            memory_mib: 64,
            parallelism: 4,
        };
        let empty_token = TokenResponse {
            access_token: "tok".into(),
            refresh_token: None,
            kdf: None,
            kdf_iterations: Some(600_000),
            kdf_memory: None,
            kdf_parallelism: None,
            key: None,
        };
        let empty_profile = SyncProfile {
            id: None,
            email: "alice@example.com".into(),
            key: None,
            private_key: None,
            account_keys: None,
            organizations: Vec::new(),
            kdf: None,
            kdf_iterations: None,
            kdf_memory: None,
            kdf_parallelism: None,
        };
        assert_eq!(
            resolve_effective_kdf(prelogin_argon, &empty_token, &empty_profile).unwrap(),
            prelogin_argon,
            "omitted token/profile kdf must preserve Argon2id prelogin_kdf instead of defaulting to PBKDF2"
        );

        let profile_argon = SyncProfile {
            kdf: Some(1),
            kdf_iterations: Some(2),
            kdf_memory: Some(32),
            kdf_parallelism: Some(2),
            ..empty_profile
        };
        assert_eq!(
            resolve_effective_kdf(
                KdfConfig::Pbkdf2Sha256 {
                    iterations: 100_000
                },
                &empty_token,
                &profile_argon
            )
            .unwrap(),
            KdfConfig::Argon2id {
                iterations: 2,
                memory_mib: 32,
                parallelism: 2,
            },
            "profile KDF tuple must not mix stray kdf_iterations from token when token.kdf is None"
        );

        let token_override = TokenResponse {
            access_token: "tok".into(),
            refresh_token: None,
            kdf: Some(0),
            kdf_iterations: Some(250_000),
            kdf_memory: None,
            kdf_parallelism: None,
            key: None,
        };
        assert_eq!(
            resolve_effective_kdf(prelogin_argon, &token_override, &profile_argon).unwrap(),
            KdfConfig::Pbkdf2Sha256 {
                iterations: 250_000
            },
            "present token.kdf takes precedence as an atomic tuple over profile.kdf"
        );
    }

    #[test]
    fn rejects_empty_or_null_two_factor_providers_and_classifies_error_description_codes() {
        for body in [
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password","TwoFactorProviders":null}"#,
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password","TwoFactorProviders":[]}"#,
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password","TwoFactorProviders2":{}}"#,
        ] {
            let err = parse_token_error_response(400, body, false);
            assert_eq!(
                err,
                VaultError::Unauthorized("invalid email or master password".into()),
                "valid JSON with null/empty TwoFactorProviders must not misfire as TwoFactorRequired: {body}"
            );
        }

        for (body, kind) in [
            (
                r#"{"error":"invalid_grant","error_description":"device_error"}"#,
                "device",
            ),
            (
                r#"{"error":"invalid_request","error_description":"version_header_missing"}"#,
                "version",
            ),
            (
                r#"{"error":"invalid_request","error_description":"invalid_client_version"}"#,
                "version",
            ),
        ] {
            let err = parse_token_error_response(400, body, false);
            match kind {
                "device" => assert!(
                    matches!(err, VaultError::DeviceVerificationRequired(_)),
                    "expected DeviceVerificationRequired for {body}, got {err:?}"
                ),
                "version" => assert!(
                    matches!(err, VaultError::ClientVersionRejected(_)),
                    "expected ClientVersionRejected for {body}, got {err:?}"
                ),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn selects_best_code_capable_two_factor_provider_with_zero_default() {
        assert_eq!(
            select_two_factor_provider(
                r#"{"TwoFactorProviders":["3","1","0"],"TwoFactorProviders2":{"0":null,"1":{"Email":"a***@example.com"},"3":{"Nfc":true}}}"#
            ),
            "0",
            "Authenticator TOTP (0) takes highest priority"
        );
        assert_eq!(
            select_two_factor_provider(
                r#"{"TwoFactorProviders":["3","1"],"TwoFactorProviders2":{"1":{"Email":"a***@example.com"},"3":{"Nfc":true}}}"#
            ),
            "1",
            "Email OTP (1) is chosen when Authenticator TOTP (0) is absent"
        );
        assert_eq!(
            select_two_factor_provider(r#"{"TwoFactorProviders":[1]}"#),
            "1",
            "integer TwoFactorProviders array is supported"
        );
        assert_eq!(
            select_two_factor_provider(r#"{"twoFactorProviders2":{"3":{"Nfc":true},"7":{}}}"#),
            "3",
            "YubiKey OTP (3) is chosen ahead of non-code WebAuthn (7)"
        );
        assert_eq!(
            select_two_factor_provider(r#"{"TwoFactorProviders":["7","5"]}"#),
            "0",
            "falls back to default provider 0 when only non-code providers are listed"
        );
        assert_eq!(
            select_two_factor_provider("non-json TwoFactorProviders"),
            "0",
            "falls back to default provider 0 on non-JSON body"
        );
    }

    #[test]
    fn rejects_server_urls_containing_userinfo_credentials() {
        for raw in [
            "https://user:secret-token@vault.example.com",
            "https://user@vault.example.com/",
            "https://:secret-token@vault.example.com",
            "http://admin:secret-token@127.0.0.1:8080",
        ] {
            let err = VaultwardenClient::validate_server_url(raw).unwrap_err();
            assert!(
                matches!(err, VaultError::InvalidInput(_)),
                "URL with userinfo must fail with InvalidInput: {raw} -> {err:?}"
            );
            assert!(
                !err.to_string().contains("secret-token")
                    && !err.user_facing_message().contains("secret-token"),
                "error message must never echo embedded userinfo secrets"
            );
        }
    }

    #[test]
    fn to_cose_bytes_zeroizes_temporary_cose_key_buffers() {
        let key = SymmetricKey::xaes256_gcm([0x5c; 16], [0xa7; 32]);
        let mut cose_key = key.build_raw_cose_key().unwrap();
        let encoded = serialize_and_zeroize_cose_key(&mut cose_key).unwrap();
        assert!(
            cose_key.key_id.iter().all(|&b| b == 0),
            "temporary CoseKey key_id must be zeroized immediately after serialization"
        );
        for (_, val) in &cose_key.params {
            if let CborValue::Bytes(bytes) = val {
                assert!(
                    bytes.iter().all(|&b| b == 0),
                    "temporary CoseKey raw key parameter k must be zeroized immediately after serialization"
                );
            }
        }
        let round_trip = SymmetricKey::from_cose_bytes(&encoded).unwrap();
        let ct = encrypt_cose_type7_utf8("cose-zeroize-check", &[0x11; 24], &key).unwrap();
        assert_eq!(
            &*decrypt_cipher_string(&ct, &round_trip).unwrap(),
            b"cose-zeroize-check",
            "serialized COSE_Key bytes remain valid after temporary CoseKey is zeroized"
        );
    }

    #[test]
    fn encrypt_cipher_utf8_round_trips_all_authenticated_symmetric_key_algorithms() {
        let keys = [
            (
                "V1 Aes256CbcHmac",
                SymmetricKey::aes256_cbc_hmac([0x12; 32], [0x34; 32]),
                "2.",
            ),
            (
                "V2 Aes256Gcm",
                SymmetricKey::aes256_gcm([0xaa; 16], [0x55; 32]),
                "7.",
            ),
            (
                "V2 XChaCha20Poly1305",
                SymmetricKey::xchacha20_poly1305([0xbb; 16], [0x66; 32]),
                "7.",
            ),
            (
                "V2 XAes256Gcm",
                SymmetricKey::xaes256_gcm([0xcc; 16], [0x77; 32]),
                "7.",
            ),
        ];
        for (label, key, prefix) in keys {
            for sample in ["", "simple-pass", "P@ssw0rd!日本語🔑", &"a".repeat(96)] {
                let ct1 = encrypt_cipher_utf8(sample, &key).unwrap();
                let ct2 = encrypt_cipher_utf8(sample, &key).unwrap();
                assert!(
                    ct1.starts_with(prefix),
                    "{label}: expected prefix {prefix}, got {ct1}"
                );
                assert_ne!(
                    ct1, ct2,
                    "{label}: fresh CSPRNG IV/nonce must produce distinct ciphertexts"
                );
                let dec = decrypt_cipher_string(&ct1, &key).unwrap();
                assert_eq!(
                    std::str::from_utf8(&dec).unwrap(),
                    sample,
                    "{label}: round-trip plaintext mismatch"
                );
            }
        }
        let legacy = SymmetricKey::aes256_cbc([0x99; 32]);
        assert!(
            encrypt_cipher_utf8("legacy", &legacy).is_err(),
            "legacy unauthenticated AES-256-CBC key must be rejected for encryption"
        );
    }

    fn make_mcp_test_item(
        cipher_id: &str,
        name: &str,
        folder_name: Option<&str>,
        url: &str,
    ) -> VaultLoginItem {
        VaultLoginItem {
            cipher_id: cipher_id.to_owned(),
            name: name.to_owned(),
            folder_id: folder_name.map(|f| format!("folder-{f}")),
            folder_name: folder_name.map(str::to_owned),
            organization_id: None,
            uris: vec![VaultLoginUri {
                raw_url: url.to_owned(),
                origin: WebOrigin::from_url_str(url).expect("valid test url"),
                match_mode: UriMatchMode::Default,
            }],
            username: Some(SecretString::new(format!("{cipher_id}@example.com"))),
            password: Some(SecretString::new(format!("pw-secret-{cipher_id}"))),
            totp_seed: Some(SecretString::new("JBSWY3DPEHPK3PXP")),
        }
    }

    fn make_mcp_test_vault(items: Vec<VaultLoginItem>) -> VaultwardenVault {
        VaultwardenVault {
            resume: None,
            unlocked: Some(UnlockedVault {
                server_url: BITWARDEN_US_VAULT_URL.to_owned(),
                email: "tester@example.com".to_owned(),
                access_token: SecretString::new("tok-secret"),
                user_key: SymmetricKey::aes256_cbc([0x11; 32]),
                org_keys: HashMap::new(),
                folders: vec![
                    VaultFolder {
                        id: "folder-AI".to_owned(),
                        name: "AI".to_owned(),
                    },
                    VaultFolder {
                        id: "folder-Personal".to_owned(),
                        name: "Personal".to_owned(),
                    },
                ],
                items,
                raw_ciphers: HashMap::new(),
            }),
        }
    }

    #[test]
    fn mcp_folder_boundary_filters_candidates_and_rejects_disallowed_targets() {
        let url = "https://app.example.com/login";
        let ai_item = make_mcp_test_item("cipher-ai", "AI Account", Some("AI"), url);
        let personal_item =
            make_mcp_test_item("cipher-personal", "Personal Account", Some("Personal"), url);
        let uncat_item = make_mcp_test_item("cipher-none", "Uncategorized Account", None, url);
        let allowed = vec!["AI".to_owned()];

        assert!(is_item_allowed_for_mcp(&ai_item, &allowed), "AI allowed");
        assert!(
            !is_item_allowed_for_mcp(&personal_item, &allowed),
            "Personal denied"
        );
        assert!(
            !is_item_allowed_for_mcp(&uncat_item, &allowed),
            "None denied"
        );
        assert!(
            !is_item_allowed_for_mcp(&ai_item, &[]),
            "empty list denies all"
        );

        let vault = make_mcp_test_vault(vec![ai_item, personal_item, uncat_item]);
        let candidates = vault
            .mcp_candidates_for_url(url, Some("AI"), &allowed)
            .expect("list mcp candidates");
        assert_eq!(candidates.len(), 1, "only AI candidate returned");
        assert_eq!(candidates[0].cipher_id, "cipher-ai", "AI cipher matched");
        assert_eq!(candidates[0].folder_name, "AI", "folder_name populated");
        let serialized = serde_json::to_string(&candidates).expect("serialize candidates");
        assert!(
            !serialized.contains("pw-secret") && !serialized.contains("JBSWY3DPEHPK3PXP"),
            "candidate summary JSON must never contain passwords or TOTP seeds"
        );

        for denied in [Some("cipher-personal"), Some("cipher-none")] {
            assert_eq!(
                vault
                    .verify_mcp_autofill_target(denied, url, None, &allowed)
                    .unwrap_err(),
                VaultError::McpFolderNotAllowed,
                "disallowed folder must fail with McpFolderNotAllowed: {denied:?}"
            );
        }
        assert_eq!(
            vault
                .verify_mcp_autofill_target(None, url, None, &[])
                .unwrap_err(),
            VaultError::McpFolderNotAllowed,
            "empty allowed list fails with McpFolderNotAllowed"
        );
        assert!(
            matches!(
                vault.verify_mcp_autofill_target(
                    None,
                    "https://other.example.org/login",
                    None,
                    &allowed,
                ),
                Err(VaultError::ItemNotFound(_))
            ),
            "no URL match returns ItemNotFound"
        );
        let verified = vault
            .verify_mcp_autofill_target(None, url, Some("AI"), &allowed)
            .expect("auto-select allowed AI item");
        assert_eq!(verified.cipher_id, "cipher-ai", "auto-select picks AI item");
    }

    #[test]
    fn equivalent_registrable_domains_match_x_and_twitter_safely() {
        assert!(
            are_equivalent_registrable_domains("x.com", "twitter.com"),
            "x.com and twitter.com must be equivalent"
        );
        assert!(
            are_equivalent_registrable_domains("TWITTER.COM", "x.com."),
            "case and trailing dot normalization must match"
        );
        assert!(
            !are_equivalent_registrable_domains("x.com", "example.com"),
            "unrelated domains must not match"
        );

        let twitter_uri = VaultLoginUri {
            raw_url: "https://twitter.com/i/flow/login".into(),
            origin: WebOrigin::from_url_str("https://twitter.com/i/flow/login")
                .expect("valid twitter origin"),
            match_mode: UriMatchMode::Default,
        };
        assert_eq!(
            match_url_against_uri("https://x.com/i/flow/login", &twitter_uri),
            Some(OriginMatchKind::RegistrableDomain),
            "HTTPS x.com matches HTTPS twitter.com under Default mode"
        );
        assert_eq!(
            match_url_against_uri("https://mobile.x.com/login", &twitter_uri),
            Some(OriginMatchKind::RegistrableDomain),
            "subdomain of x.com matches twitter.com under Default mode"
        );
        assert_eq!(
            match_url_against_uri("http://x.com/login", &twitter_uri),
            None,
            "HTTPS twitter.com credential must never downgrade to plaintext HTTP x.com"
        );
        assert_eq!(
            match_url_against_uri("https://x.com:8443/login", &twitter_uri),
            None,
            "non-default port must not match equivalent registrable domain"
        );

        let host_only = VaultLoginUri {
            match_mode: UriMatchMode::Host,
            ..twitter_uri
        };
        assert_eq!(
            match_url_against_uri("https://x.com/login", &host_only),
            None,
            "Host match mode must not expand to equivalent domains"
        );
    }
}
