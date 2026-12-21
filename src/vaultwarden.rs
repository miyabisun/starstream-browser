//! Vaultwarden Prelogin / Token / Sync client, in-memory decryption, origin matching, and locking.
//!
//! Master passwords, derived keys, access tokens, usernames, passwords, and TOTP seeds are
//! protected with `Zeroize` / `ZeroizeOnDrop`, redacted from `Debug`, and never persisted.

use std::{collections::HashMap, fmt, time::Duration};

use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64_URL},
};
use cbc::{
    Decryptor, Encryptor,
    cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7},
};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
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

pub const DEFAULT_VAULTWARDEN_URL: &str = "https://vault.sis.jp";

const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
const MAX_ARGON2_ITERATIONS: u32 = 64;
const MAX_ARGON2_MEMORY_MIB: u32 = 1024;
const MAX_ARGON2_PARALLELISM: u32 = 32;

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

/// KDF parameters configured on the Vaultwarden account.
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

/// 64-byte Bitwarden symmetric key (`32B AES-256` + optional `32B HMAC-SHA256`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    pub enc: [u8; 32],
    pub mac: Option<[u8; 32]>,
}

impl fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SymmetricKey")
            .field("enc", &"[REDACTED]")
            .field("has_mac", &self.mac.is_some())
            .finish()
    }
}

impl SymmetricKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        match bytes.len() {
            64 => {
                let mut enc = [0_u8; 32];
                let mut mac = [0_u8; 32];
                enc.copy_from_slice(&bytes[..32]);
                mac.copy_from_slice(&bytes[32..64]);
                Ok(Self {
                    enc,
                    mac: Some(mac),
                })
            }
            32 => {
                let mut enc = [0_u8; 32];
                enc.copy_from_slice(bytes);
                Ok(Self { enc, mac: None })
            }
            len => Err(VaultError::Crypto(format!(
                "unexpected symmetric key length: {len}"
            ))),
        }
    }
}

/// Errors produced by Vaultwarden authentication, decryption, or matching.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VaultError {
    Locked,
    InsecureServerUrl(String),
    InvalidInput(String),
    Network(String),
    Unauthorized(String),
    TwoFactorRequired,
    UnsupportedKdf(String),
    Crypto(String),
    OriginMismatch,
    ItemNotFound(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => f.write_str("vault is locked"),
            Self::InsecureServerUrl(msg) => write!(f, "insecure Vaultwarden URL: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid Vaultwarden input: {msg}"),
            Self::Network(msg) => write!(f, "Vaultwarden network error: {msg}"),
            Self::Unauthorized(msg) => write!(f, "Vaultwarden authentication failed: {msg}"),
            Self::TwoFactorRequired => f.write_str("two-factor code required"),
            Self::UnsupportedKdf(msg) => write!(f, "unsupported KDF configuration: {msg}"),
            Self::Crypto(msg) => write!(f, "vault decryption failed: {msg}"),
            Self::OriginMismatch => f.write_str("current page origin does not match vault item"),
            Self::ItemNotFound(id) => write!(f, "vault item not found: {id}"),
        }
    }
}

impl std::error::Error for VaultError {}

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

/// Sanitized web URI attached to a decrypted Vaultwarden Login item.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize)]
pub struct VaultLoginUri {
    pub raw_url: String,
    #[zeroize(skip)]
    pub origin: WebOrigin,
    #[zeroize(skip)]
    pub match_mode: UriMatchMode,
}

/// Decrypted in-memory Vaultwarden Login item.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VaultLoginItem {
    pub cipher_id: String,
    pub name: String,
    pub folder_name: Option<String>,
    pub organization_id: Option<String>,
    pub uris: Vec<VaultLoginUri>,
    pub username: Option<SecretString>,
    pub password: Option<SecretString>,
    pub totp_seed: Option<SecretString>,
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

/// Deserialized Vaultwarden `GET /api/sync` response.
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
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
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
    let mut enc = [0_u8; 32];
    let mut mac = [0_u8; 32];
    hk.expand(b"enc", &mut enc)
        .expect("32-byte HKDF output is valid");
    hk.expand(b"mac", &mut mac)
        .expect("32-byte HKDF output is valid");
    SymmetricKey {
        enc,
        mac: Some(mac),
    }
}

pub fn decrypt_cipher_string(
    cipher_str: &str,
    key: &SymmetricKey,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let (kind, rest) = cipher_str
        .split_once('.')
        .ok_or_else(|| VaultError::Crypto("malformed cipher string".into()))?;
    let parts: Vec<&str> = rest.split('|').collect();
    match kind {
        "2" => {
            if parts.len() != 3 {
                return Err(VaultError::Crypto(
                    "type 2 cipher string requires iv|ct|mac".into(),
                ));
            }
            let mac_key = key.mac.as_ref().ok_or_else(|| {
                VaultError::Crypto("MAC key required for type 2 cipher string".into())
            })?;
            let iv = B64
                .decode(parts[0])
                .map_err(|_| VaultError::Crypto("invalid base64 IV".into()))?;
            let ct = B64
                .decode(parts[1])
                .map_err(|_| VaultError::Crypto("invalid base64 ciphertext".into()))?;
            let expected_mac = B64
                .decode(parts[2])
                .map_err(|_| VaultError::Crypto("invalid base64 MAC".into()))?;

            let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key)
                .map_err(|_| VaultError::Crypto("HMAC key init failed".into()))?;
            mac.update(&iv);
            mac.update(&ct);
            mac.verify_slice(&expected_mac)
                .map_err(|_| VaultError::Crypto("HMAC verification failed".into()))?;

            aes_cbc_decrypt(&key.enc, &iv, &ct)
        }
        "0" => {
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
            aes_cbc_decrypt(&key.enc, &iv, &ct)
        }
        other => Err(VaultError::Crypto(format!(
            "unsupported symmetric cipher type: {other}"
        ))),
    }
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
    let mac_key = key
        .mac
        .as_ref()
        .ok_or_else(|| VaultError::Crypto("MAC key required for type 2 encryption".into()))?;
    let encryptor = Encryptor::<Aes256>::new((&key.enc).into(), iv.into());
    let ct = encryptor.encrypt_padded_vec::<Pkcs7>(plaintext);
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key)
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

fn decrypt_optional_secret(enc_field: Option<&str>, key: &SymmetricKey) -> Option<SecretString> {
    let enc = enc_field?;
    let raw = decrypt_cipher_string(enc, key).ok()?;
    let utf8 = std::str::from_utf8(&raw).ok()?;
    if utf8.is_empty() {
        return None;
    }
    Some(SecretString::new(utf8))
}

fn decrypt_org_keys(
    profile: &SyncProfile,
    user_key: &SymmetricKey,
) -> HashMap<String, SymmetricKey> {
    let mut map = HashMap::new();
    let Some(enc_priv) = profile.private_key.as_deref() else {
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
) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for folder in folders {
        let id = folder.id.trim();
        let Some(enc_name) = folder.name.as_deref() else {
            continue;
        };
        if id.is_empty() {
            continue;
        }
        if let Ok(bytes) = decrypt_cipher_string(enc_name, user_key)
            && let Ok(text) = std::str::from_utf8(&bytes)
        {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                map.insert(id.to_owned(), trimmed.to_owned());
            }
        }
    }
    map
}

fn decrypt_single_login_cipher(
    cipher: &SyncCipher,
    user_key: &SymmetricKey,
    org_keys: &HashMap<String, SymmetricKey>,
    folder_names: &HashMap<String, String>,
) -> Option<VaultLoginItem> {
    if cipher.deleted_date.is_some() || cipher.cipher_type != 1 {
        return None;
    }
    let cipher_id = cipher.id.trim();
    if cipher_id.is_empty() {
        return None;
    }
    let base_key = match cipher.organization_id.as_deref() {
        Some(org_id) => org_keys.get(org_id)?,
        None => user_key,
    };

    let per_cipher_key = match cipher.key.as_deref() {
        Some(enc_k) => {
            let raw = decrypt_cipher_string(enc_k, base_key).ok()?;
            Some(SymmetricKey::from_bytes(&raw).ok()?)
        }
        None => None,
    };
    let active_key = per_cipher_key.as_ref().unwrap_or(base_key);

    let enc_name = cipher.name.as_deref()?;
    let name_bytes = decrypt_cipher_string(enc_name, active_key).ok()?;
    let name = std::str::from_utf8(&name_bytes).ok()?.trim().to_owned();
    if name.is_empty() {
        return None;
    }

    let folder_name = cipher
        .folder_id
        .as_deref()
        .and_then(|fid| folder_names.get(fid.trim()).cloned());

    let (username, password, totp_seed, uris) = match &cipher.login {
        Some(login) => {
            let user = decrypt_optional_secret(login.username.as_deref(), active_key);
            let pw = decrypt_optional_secret(login.password.as_deref(), active_key);
            let totp = decrypt_optional_secret(login.totp.as_deref(), active_key);
            let mut clean_uris = Vec::new();
            if let Some(raw_uris) = &login.uris {
                for entry in raw_uris {
                    let Some(enc_uri) = entry.uri.as_deref() else {
                        continue;
                    };
                    let Ok(uri_bytes) = decrypt_cipher_string(enc_uri, active_key) else {
                        continue;
                    };
                    let Ok(uri_text) = std::str::from_utf8(&uri_bytes) else {
                        continue;
                    };
                    if let Ok(sanitized_url) = sanitize_vault_login_uri(uri_text)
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
    let stretched = stretch_master_key(master_key);

    let encrypted_user_key = payload
        .profile
        .key
        .as_deref()
        .or(fallback_key)
        .ok_or_else(|| VaultError::Crypto("missing user symmetric key in sync profile".into()))?;
    let raw_user_key = decrypt_cipher_string(encrypted_user_key, &stretched).map_err(|_| {
        VaultError::Unauthorized("invalid master password or corrupted user key".into())
    })?;
    let user_key = SymmetricKey::from_bytes(&raw_user_key)?;

    let org_keys = decrypt_org_keys(&payload.profile, &user_key);
    let folder_names = decrypt_folder_names(&payload.folders, &user_key);

    let items = payload
        .ciphers
        .iter()
        .filter_map(|cipher| {
            decrypt_single_login_cipher(cipher, &user_key, &org_keys, &folder_names)
        })
        .collect();

    Ok(items)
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
                && tab_reg == uri_reg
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

const fn platform_device_type() -> &'static str {
    if cfg!(target_os = "macos") {
        "7"
    } else if cfg!(target_os = "windows") {
        "6"
    } else {
        "8"
    }
}

/// HTTP client speaking the Vaultwarden Prelogin / Token / Sync API.
#[derive(Clone)]
pub struct VaultwardenClient {
    server_url: String,
    device_id: String,
    agent: ureq::Agent,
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
                "Vaultwarden server URL cannot be empty".into(),
            ));
        }
        let clean = sanitize_external_http_url(trimmed)
            .map_err(|e| VaultError::InvalidInput(e.to_string()))?;
        let parsed = Url::parse(&clean)
            .map_err(|e| VaultError::InvalidInput(format!("invalid URL: {e}")))?;
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(VaultError::InvalidInput(
                "Vaultwarden server URL cannot include query or fragment".into(),
            ));
        }
        let origin = WebOrigin::from_url_str(&clean)
            .ok_or_else(|| VaultError::InvalidInput("missing server origin".into()))?;
        if origin.scheme == HttpScheme::Http && !origin.is_loopback() {
            return Err(VaultError::InsecureServerUrl(
                "HTTPS is required for non-loopback Vaultwarden servers".into(),
            ));
        }
        Ok(clean.trim_end_matches('/').to_owned())
    }

    pub fn new(server_url: &str) -> Result<Self, VaultError> {
        let clean_url = Self::validate_server_url(server_url)?;
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(30)))
            .build();
        Ok(Self {
            server_url: clean_url,
            device_id: Uuid::new_v4().to_string(),
            agent: config.into(),
        })
    }

    pub fn server_url(&self) -> &str {
        &self.server_url
    }

    pub fn prelogin(&self, email: &str) -> Result<KdfConfig, VaultError> {
        let email_lower = email.trim().to_lowercase();
        if email_lower.is_empty() {
            return Err(VaultError::InvalidInput("email cannot be empty".into()));
        }

        let primary_url = format!("{}/identity/accounts/prelogin", self.server_url);
        let mut resp = self
            .agent
            .post(&primary_url)
            .send_json(json!({ "email": email_lower }))
            .map_err(|e| VaultError::Network(format!("prelogin request failed: {e}")))?;

        if resp.status().as_u16() == 404 {
            let fallback_url = format!("{}/api/accounts/prelogin", self.server_url);
            resp = self
                .agent
                .post(&fallback_url)
                .send_json(json!({ "email": email_lower }))
                .map_err(|e| VaultError::Network(format!("prelogin fallback failed: {e}")))?;
        }

        let status = resp.status().as_u16();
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

    fn authenticate_token(
        &self,
        email_lower: &str,
        master_password_hash: &str,
        two_factor_code: Option<&str>,
    ) -> Result<TokenResponse, VaultError> {
        let url = format!("{}/identity/connect/token", self.server_url);
        let auth_email = B64_URL.encode(email_lower.as_bytes());

        let mut form: Vec<(&str, &str)> = vec![
            ("grant_type", "password"),
            ("username", email_lower),
            ("password", master_password_hash),
            ("scope", "api offline_access"),
            ("client_id", "desktop"),
            ("deviceType", platform_device_type()),
            ("deviceIdentifier", &self.device_id),
            ("deviceName", "Starstream Browser"),
        ];
        if let Some(code) = two_factor_code.map(str::trim).filter(|c| !c.is_empty()) {
            form.push(("twoFactorToken", code));
            form.push(("twoFactorProvider", "0"));
            form.push(("twoFactorRemember", "0"));
        }

        let mut resp = self
            .agent
            .post(&url)
            .header("Auth-Email", &auth_email)
            .send_form(form)
            .map_err(|e| VaultError::Network(format!("token request failed: {e}")))?;

        let status = resp.status().as_u16();
        if status == 400 || status == 401 || status == 403 {
            let body_text = resp.body_mut().read_to_string().unwrap_or_default();
            if body_text.contains("TwoFactorProviders") {
                return Err(VaultError::TwoFactorRequired);
            }
            return Err(VaultError::Unauthorized(
                "invalid email or master password".into(),
            ));
        }
        if !(200..300).contains(&status) {
            return Err(VaultError::Network(format!(
                "token endpoint returned HTTP {status}"
            )));
        }

        resp.body_mut()
            .read_json::<TokenResponse>()
            .map_err(|e| VaultError::Network(format!("invalid token JSON: {e}")))
    }

    fn fetch_sync(&self, access_token: &str) -> Result<SyncPayload, VaultError> {
        let url = format!("{}/api/sync", self.server_url);
        let auth_value = Zeroizing::new(format!("Bearer {access_token}"));
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", auth_value.as_str())
            .call()
            .map_err(|e| VaultError::Network(format!("sync request failed: {e}")))?;

        let status = resp.status().as_u16();
        if status == 401 || status == 403 {
            return Err(VaultError::Unauthorized(
                "Vaultwarden rejected access token".into(),
            ));
        }
        if !(200..300).contains(&status) {
            return Err(VaultError::Network(format!(
                "sync endpoint returned HTTP {status}"
            )));
        }

        resp.body_mut()
            .read_json::<SyncPayload>()
            .map_err(|e| VaultError::Network(format!("invalid sync JSON: {e}")))
    }
}

/// In-memory Vaultwarden session holding decrypted Login items until [`Self::lock`] or drop.
#[derive(Default)]
pub struct VaultwardenVault {
    unlocked: Option<UnlockedVault>,
}

struct UnlockedVault {
    server_url: String,
    email: String,
    access_token: SecretString,
    items: Vec<VaultLoginItem>,
}

impl Zeroize for UnlockedVault {
    fn zeroize(&mut self) {
        self.server_url.zeroize();
        self.email.zeroize();
        self.access_token.zeroize();
        self.items.zeroize();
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
            .field("is_unlocked", &self.is_unlocked())
            .field(
                "item_count",
                &self.unlocked.as_ref().map_or(0, |u| u.items.len()),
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

        let token = client.authenticate_token(&email_lower, &pw_hash, two_factor_code)?;
        let payload = client.fetch_sync(&token.access_token)?;

        let effective_kdf = resolve_effective_kdf(prelogin_kdf, &token, &payload.profile)?;
        let profile_email_lower = payload.profile.email.trim().to_lowercase();

        let items = if effective_kdf == prelogin_kdf && profile_email_lower == email_lower {
            decrypt_sync_payload_with_master_key(&payload, token.key.as_deref(), &master_key)?
        } else {
            decrypt_sync_payload(
                &payload,
                token.key.as_deref(),
                &master_password,
                effective_kdf,
            )?
        };
        let count = items.len();

        self.lock();
        self.unlocked = Some(UnlockedVault {
            server_url: client.server_url().to_owned(),
            email: email_lower,
            access_token: SecretString::new(token.access_token.clone()),
            items,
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
        let items = decrypt_sync_payload(payload, fallback_key, &master_password, kdf)?;
        let count = items.len();
        self.lock();
        self.unlocked = Some(UnlockedVault {
            server_url: clean_server,
            email: payload.profile.email.trim().to_lowercase(),
            access_token: SecretString::new(String::new()),
            items,
        });
        Ok(count)
    }

    pub fn lock(&mut self) {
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
}

impl Drop for VaultwardenVault {
    fn drop(&mut self) {
        self.lock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let key = SymmetricKey {
            enc: [0xaa; 32],
            mac: Some([0xbb; 32]),
        };
        let valid = encrypt_type2(b"top-secret", &[0x11; 16], &key).unwrap();
        assert_eq!(
            &*decrypt_cipher_string(&valid, &key).unwrap(),
            b"top-secret",
            "round-trips valid type-2 cipher string"
        );

        // Tamper with the last character of the MAC -> must fail HMAC verification without panic.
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

        // Multi-tenant private suffix isolation (github.io).
        let gh_alice = make_uri("https://alice.github.io/app", UriMatchMode::Default);
        assert_eq!(
            match_url_against_uri("https://bob.github.io/app", &gh_alice),
            None,
            "different tenants on github.io must never share credentials"
        );

        // Localhost / port isolation.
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

        // Host-only and Never match modes.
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

        // HTTP-registered legacy entry can match upgraded HTTPS on the same host, while StartsWith and Exact enforce paths.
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

        // Legacy type 0 (`0.iv|ct` without HMAC)
        let key = SymmetricKey {
            enc: [0x3c; 32],
            mac: None,
        };
        let iv = [0x07_u8; 16];
        let ct = Encryptor::<Aes256>::new((&key.enc).into(), (&iv).into())
            .encrypt_padded_vec::<Pkcs7>(b"legacy-vault-secret");
        let type0 = format!("0.{}|{}", B64.encode(iv), B64.encode(ct));
        assert_eq!(
            &*decrypt_cipher_string(&type0, &key).unwrap(),
            b"legacy-vault-secret",
            "decrypts legacy type-0 AES-256-CBC cipher string"
        );

        // Type 3 RSA-OAEP-SHA256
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

        let user_key = SymmetricKey {
            enc: [0x44; 32],
            mac: Some([0x55; 32]),
        };
        let mut user_key_raw = Vec::with_capacity(64);
        user_key_raw.extend_from_slice(&user_key.enc);
        user_key_raw.extend_from_slice(user_key.mac.as_ref().unwrap());
        let enc_user_key = encrypt_type2(&user_key_raw, &[0x01; 16], &stretched).unwrap();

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

        // Trailing-dot .localhost. and .local. must never cross-match via PSL.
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
}
