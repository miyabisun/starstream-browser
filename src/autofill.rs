//! Origin-reverified Vaultwarden autofill payload preparation, controlled-input JS body, and report parsing.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{
    totp::{TotpCode, TotpError},
    url_input::WebOrigin,
    vaultwarden::{SecretString, VaultError, VaultwardenVault},
};

const AUTOFILL_JS_BODY: &str = r#"
if (window !== window.top) {
  return JSON.stringify({
    applied: false,
    fields: { username: false, password: false, totp: false },
    rejection_reason: "subframe_blocked"
  });
}

const loc = window.location;
const proto = (loc.protocol || "").toLowerCase();
if (proto !== "https:" && proto !== "http:") {
  return JSON.stringify({
    applied: false,
    fields: { username: false, password: false, totp: false },
    rejection_reason: "non_http_origin"
  });
}

let host = (loc.hostname || "").toLowerCase();
if (!host.startsWith("[") && host.endsWith(".")) {
  host = host.slice(0, -1);
}
const defaultPort = proto === "https:" ? "443" : "80";
const portPart = loc.port && loc.port !== defaultPort ? `:${loc.port}` : "";
const liveOrigin = `${proto}//${host}${portPart}`;
if (liveOrigin !== expectedOrigin) {
  return JSON.stringify({
    applied: false,
    fields: { username: false, password: false, totp: false },
    rejection_reason: "dom_origin_mismatch"
  });
}

const excludedTypes = new Set([
  "hidden", "submit", "button", "reset", "checkbox", "radio",
  "file", "image", "range", "color", "date", "time", "month", "week"
]);

function isFillableInput(el) {
  if (!(el instanceof window.HTMLInputElement)) return false;
  if (el.disabled || el.readOnly) return false;
  const rawType = (el.getAttribute("type") || "text").toLowerCase().trim();
  if (excludedTypes.has(rawType)) return false;
  const style = window.getComputedStyle(el);
  if (style.display === "none" || style.visibility === "hidden") return false;
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
}

function attrText(el) {
  return [
    el.autocomplete || "",
    el.name || "",
    el.id || "",
    el.placeholder || "",
    el.getAttribute("aria-label") || ""
  ].join(" ").toLowerCase();
}

const inputs = Array.from(document.querySelectorAll("input")).filter(isFillableInput);

let passwordEl = null;
for (const el of inputs) {
  if ((el.type || "").toLowerCase() === "password") {
    passwordEl = el;
    if ((el.autocomplete || "").toLowerCase().includes("current-password")) {
      break;
    }
  }
}

const totpPattern = /(?:^|[\s_-])(totp|otp|2fa|mfa|two[-_]?factor|one[-_]?time|auth[-_]?code|verification|passcode|token)(?:$|[\s_-])/i;
let totpEl = null;
for (const el of inputs) {
  if (el === passwordEl) continue;
  const t = (el.type || "").toLowerCase();
  if (t === "password" || t === "email") continue;
  const ac = (el.autocomplete || "").toLowerCase();
  if (ac.includes("one-time-code") || totpPattern.test(attrText(el))) {
    totpEl = el;
    break;
  }
}

const userPattern = /(user(name)?|email|login|account|mail|member|uid)/i;
const pwIndex = passwordEl ? inputs.indexOf(passwordEl) : -1;
let usernameEl = null;
let bestUserScore = 0;

for (let i = 0; i < inputs.length; i++) {
  const el = inputs[i];
  if (el === passwordEl || el === totpEl) continue;
  const t = (el.type || "text").toLowerCase();
  if (t === "password") continue;

  let score = 0;
  const ac = (el.autocomplete || "").toLowerCase();
  const meta = attrText(el);
  if (ac.includes("username") || ac.includes("email")) score += 100;
  if (t === "email") score += 80;
  if (userPattern.test(meta)) score += 60;
  if (passwordEl && el.form && el.form === passwordEl.form && i < pwIndex) score += 40;
  if (pwIndex > 0 && i < pwIndex && (t === "text" || t === "email" || t === "tel")) {
    score += Math.max(5, 25 - (pwIndex - i) * 5);
  }
  if (score > bestUserScore) {
    bestUserScore = score;
    usernameEl = el;
  }
}

function fillControlledInput(el, value) {
  if (!el || typeof value !== "string" || value.length === 0) return false;
  el.focus();
  const protoDesc = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, "value");
  const ownDesc = Object.getOwnPropertyDescriptor(el, "value");
  if (protoDesc && typeof protoDesc.set === "function") {
    protoDesc.set.call(el, value);
  } else if (ownDesc && typeof ownDesc.set === "function") {
    ownDesc.set.call(el, value);
  } else {
    el.value = value;
  }

  let inputEvt;
  if (typeof window.InputEvent === "function") {
    inputEvt = new window.InputEvent("input", {
      bubbles: true,
      composed: true,
      cancelable: false,
      inputType: "insertReplacementText",
      data: value
    });
  } else {
    inputEvt = new Event("input", { bubbles: true, composed: true });
  }
  el.dispatchEvent(inputEvt);
  el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  return el.value === value;
}

const filledUsername = typeof username === "string" && username.length > 0
  ? fillControlledInput(usernameEl, username)
  : false;
const filledPassword = typeof password === "string" && password.length > 0
  ? fillControlledInput(passwordEl, password)
  : false;
const filledTotp = typeof totp === "string" && totp.length > 0
  ? fillControlledInput(totpEl, totp)
  : false;

return JSON.stringify({
  applied: filledUsername || filledPassword || filledTotp,
  fields: {
    username: filledUsername,
    password: filledPassword,
    totp: filledTotp
  },
  rejection_reason: null
});
"#;

/// Errors produced when preparing or parsing a `WebView` credential autofill operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutofillError {
    Vault(VaultError),
    InvalidTargetOrigin,
    EmptyCredentials,
    Totp(TotpError),
    ReportParse(String),
}

impl fmt::Display for AutofillError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Vault(err) => write!(f, "{err}"),
            Self::InvalidTargetOrigin => {
                f.write_str("current WebView URL does not have a valid HTTP(S) origin")
            }
            Self::EmptyCredentials => {
                f.write_str("selected vault item has no username, password, or TOTP")
            }
            Self::Totp(err) => write!(f, "{err}"),
            Self::ReportParse(msg) => write!(f, "invalid autofill JS report: {msg}"),
        }
    }
}

impl std::error::Error for AutofillError {}

/// Zeroize-protected credential bundle approved for a single verified `WebOrigin`.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct AutofillPayload {
    pub cipher_id: String,
    pub item_name: String,
    #[zeroize(skip)]
    pub expected_origin: WebOrigin,
    pub username: Option<SecretString>,
    pub password: Option<SecretString>,
    pub totp: Option<TotpCode>,
}

impl fmt::Debug for AutofillPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AutofillPayload")
            .field("cipher_id", &self.cipher_id)
            .field("item_name", &self.item_name)
            .field("expected_origin", &self.expected_origin)
            .field("has_username", &self.username.is_some())
            .field("has_password", &self.password.is_some())
            .field("has_totp", &self.totp.is_some())
            .finish()
    }
}

/// Which credential inputs were filled in the target page DOM.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilledFields {
    pub username: bool,
    pub password: bool,
    pub totp: bool,
}

/// Structured result returned by the main-frame JavaScript autofill function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutofillExecutionReport {
    pub applied: bool,
    pub fields: FilledFields,
    #[serde(default)]
    pub copied_totp: bool,
    #[serde(default)]
    pub totp_remaining_seconds: Option<u32>,
    #[serde(default)]
    pub rejection_reason: Option<String>,
}

/// Re-verifies `live_webview_url` against `cipher_id` right before DOM injection and builds the
/// zeroize-protected payload (including freshly computed RFC 6238 TOTP if configured).
pub fn prepare_autofill_for_webview(
    vault: &VaultwardenVault,
    cipher_id: &str,
    live_webview_url: &str,
    unix_timestamp_secs: Option<u64>,
) -> Result<AutofillPayload, AutofillError> {
    let item = vault
        .verify_autofill_target(cipher_id, live_webview_url)
        .map_err(AutofillError::Vault)?;
    let expected_origin =
        WebOrigin::from_url_str(live_webview_url).ok_or(AutofillError::InvalidTargetOrigin)?;

    let totp = match unix_timestamp_secs {
        Some(ts) => item.generate_totp_at(ts).map_err(AutofillError::Totp)?,
        None => item.generate_totp_now().map_err(AutofillError::Totp)?,
    };

    if item.username.is_none() && item.password.is_none() && totp.is_none() {
        return Err(AutofillError::EmptyCredentials);
    }

    Ok(AutofillPayload {
        cipher_id: item.cipher_id.clone(),
        item_name: item.name.clone(),
        expected_origin,
        username: item.username.clone(),
        password: item.password.clone(),
        totp,
    })
}

/// Returns the static JavaScript function body passed to `callAsyncJavaScript`.
///
/// Secret values are passed out-of-band via `WebKit`'s structured `arguments` dictionary rather
/// than interpolated into JavaScript source text.
pub fn autofill_function_body() -> &'static str {
    AUTOFILL_JS_BODY
}

pub fn parse_autofill_report_json(
    raw_json: &str,
    copied_totp: bool,
    totp_remaining_seconds: Option<u32>,
) -> Result<AutofillExecutionReport, AutofillError> {
    let mut report: AutofillExecutionReport = serde_json::from_str(raw_json)
        .map_err(|e| AutofillError::ReportParse(format!("JSON decode error: {e}")))?;
    report.copied_totp = copied_totp;
    report.totp_remaining_seconds = if copied_totp || report.fields.totp {
        totp_remaining_seconds
    } else {
        None
    };
    Ok(report)
}

pub fn format_autofill_status_badge(report: &AutofillExecutionReport) -> String {
    if let Some(reason) = &report.rejection_reason {
        return format!("自動入力を中止しました ({reason})");
    }
    if report.applied {
        if report.copied_totp {
            if let Some(rem) = report.totp_remaining_seconds {
                return format!("自動入力完了・TOTP コピー済み (残り {rem}s)");
            }
            return "自動入力完了・TOTP コピー済み".to_owned();
        }
        return "自動入力完了".to_owned();
    }
    if report.copied_totp {
        if let Some(rem) = report.totp_remaining_seconds {
            return format!("TOTP をコピーしました (残り {rem}s)");
        }
        return "TOTP をコピーしました".to_owned();
    }
    "一致する入力欄が見つかりません".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vaultwarden::{
        KdfConfig, SymmetricKey, SyncCipher, SyncLogin, SyncPayload, SyncProfile, SyncUri,
        derive_master_key, encrypt_type2, stretch_master_key,
    };
    use zeroize::Zeroizing;

    fn portal_test_ciphers(user_key: &SymmetricKey) -> Vec<SyncCipher> {
        vec![
            SyncCipher {
                id: "cipher-portal".into(),
                cipher_type: 1,
                folder_id: None,
                name: Some(encrypt_type2(b"Starstream Portal", &[0x10; 16], user_key).unwrap()),
                key: None,
                organization_id: None,
                deleted_date: None,
                login: Some(SyncLogin {
                    username: Some(
                        encrypt_type2(b"alice@portal.example", &[0x11; 16], user_key).unwrap(),
                    ),
                    password: Some(
                        encrypt_type2(b"Sup3r-S3cret!`\"'\\", &[0x12; 16], user_key).unwrap(),
                    ),
                    totp: Some(
                        encrypt_type2(
                            b"otpauth://totp/Portal:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30",
                            &[0x13; 16],
                            user_key,
                        )
                        .unwrap(),
                    ),
                    uris: Some(vec![SyncUri {
                        uri: Some(
                            encrypt_type2(
                                b"https://login.example.co.jp/auth",
                                &[0x14; 16],
                                user_key,
                            )
                            .unwrap(),
                        ),
                        match_mode: None,
                    }]),
                }),
            },
            SyncCipher {
                id: "cipher-empty".into(),
                cipher_type: 1,
                folder_id: None,
                name: Some(encrypt_type2(b"Empty Item", &[0x20; 16], user_key).unwrap()),
                key: None,
                organization_id: None,
                deleted_date: None,
                login: Some(SyncLogin {
                    username: None,
                    password: None,
                    totp: None,
                    uris: Some(vec![SyncUri {
                        uri: Some(
                            encrypt_type2(
                                b"https://login.example.co.jp/empty",
                                &[0x21; 16],
                                user_key,
                            )
                            .unwrap(),
                        ),
                        match_mode: None,
                    }]),
                }),
            },
        ]
    }

    fn unlocked_test_vault() -> VaultwardenVault {
        let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 1_000 };
        let email = "alice@example.com";
        let master_pw = "vault-master-secret";
        let master_key = derive_master_key(master_pw, email, kdf).unwrap();
        let stretched = stretch_master_key(&master_key);

        let user_key = SymmetricKey {
            enc: [0x11; 32],
            mac: Some([0x22; 32]),
        };
        let mut raw_key = Vec::with_capacity(64);
        raw_key.extend_from_slice(&user_key.enc);
        raw_key.extend_from_slice(user_key.mac.as_ref().unwrap());
        let enc_user_key = encrypt_type2(&raw_key, &[0x01; 16], &stretched).unwrap();

        let payload = SyncPayload {
            profile: SyncProfile {
                id: Some("u-1".into()),
                email: email.into(),
                key: Some(enc_user_key),
                private_key: None,
                organizations: Vec::new(),
                kdf: Some(0),
                kdf_iterations: Some(1_000),
                kdf_memory: None,
                kdf_parallelism: None,
            },
            folders: Vec::new(),
            ciphers: portal_test_ciphers(&user_key),
        };

        let mut vault = VaultwardenVault::new();
        vault
            .unlock_from_sync_payload(
                "https://vault.sis.jp",
                &payload,
                None,
                Zeroizing::new(master_pw.into()),
                kdf,
            )
            .unwrap();
        vault
    }

    #[test]
    fn prepares_verified_payload_with_totp_and_redacts_secrets_in_debug() {
        let vault = unlocked_test_vault();
        let payload = prepare_autofill_for_webview(
            &vault,
            "cipher-portal",
            "https://app.example.co.jp/login?next=%2Fhome",
            Some(59),
        )
        .unwrap();

        assert_eq!(
            payload.expected_origin.to_string(),
            "https://app.example.co.jp",
            "expected origin locks onto the verified live WebView origin"
        );
        assert_eq!(
            payload.username.as_ref().map(SecretString::expose_secret),
            Some("alice@portal.example"),
            "username extracted"
        );
        assert_eq!(
            payload.password.as_ref().map(SecretString::expose_secret),
            Some("Sup3r-S3cret!`\"'\\"),
            "special-character password preserved without escaping loss"
        );
        let totp = payload.totp.as_ref().expect("TOTP generated");
        assert_eq!(totp.code, "287082", "RFC 6238 TOTP generated at t=59");
        assert_eq!(totp.remaining_seconds, 1, "remaining seconds computed");

        let dbg = format!("{payload:?}");
        assert!(
            !dbg.contains("Sup3r-S3cret")
                && !dbg.contains("alice@portal.example")
                && !dbg.contains("287082"),
            "Debug formatting must never leak credentials or TOTP: {dbg}"
        );
    }

    #[test]
    fn rejects_origin_mismatch_downgrade_locked_vault_blank_page_and_empty_item() {
        let mut vault = unlocked_test_vault();

        assert_eq!(
            prepare_autofill_for_webview(
                &vault,
                "cipher-portal",
                "https://phishing.evil.example/login",
                Some(59)
            )
            .unwrap_err(),
            AutofillError::Vault(VaultError::OriginMismatch),
            "cross-origin WebView URL must be rejected right before autofill"
        );

        assert_eq!(
            prepare_autofill_for_webview(
                &vault,
                "cipher-portal",
                "http://login.example.co.jp/auth",
                Some(59)
            )
            .unwrap_err(),
            AutofillError::Vault(VaultError::OriginMismatch),
            "HTTP downgrade of HTTPS credential must be rejected"
        );

        assert_eq!(
            prepare_autofill_for_webview(&vault, "cipher-portal", "about:blank", Some(59))
                .unwrap_err(),
            AutofillError::Vault(VaultError::OriginMismatch),
            "about:blank must never receive autofilled credentials"
        );

        assert_eq!(
            prepare_autofill_for_webview(
                &vault,
                "cipher-empty",
                "https://login.example.co.jp/empty",
                Some(59)
            )
            .unwrap_err(),
            AutofillError::EmptyCredentials,
            "item with no credentials returns EmptyCredentials"
        );

        vault.lock();
        assert_eq!(
            prepare_autofill_for_webview(
                &vault,
                "cipher-portal",
                "https://login.example.co.jp/auth",
                Some(59)
            )
            .unwrap_err(),
            AutofillError::Vault(VaultError::Locked),
            "locked vault rejects autofill"
        );
    }

    #[test]
    fn js_function_body_enforces_top_frame_origin_and_controlled_input_setter() {
        let js = autofill_function_body();
        assert!(
            js.contains("window !== window.top"),
            "JS must refuse execution inside subframes"
        );
        assert!(
            js.contains("expectedOrigin"),
            "JS must verify live window.location against expectedOrigin parameter"
        );
        assert!(
            js.contains("HTMLInputElement.prototype"),
            "JS must use native HTMLInputElement value setter for React/Svelte controlled inputs"
        );
        assert!(
            js.contains("new Event(\"change\"") || js.contains("new Event('change'"),
            "JS must dispatch bubbling change event after input event"
        );
    }

    #[test]
    fn parses_autofill_report_json_and_formats_status_badge() {
        let raw = r#"{"applied":true,"fields":{"username":true,"password":true,"totp":true},"rejection_reason":null}"#;
        let report = parse_autofill_report_json(raw, true, Some(24)).unwrap();
        assert!(report.applied, "applied parsed");
        assert!(
            report.fields.username && report.fields.password && report.fields.totp,
            "all fields filled"
        );
        assert!(report.copied_totp, "copied_totp attached");
        assert_eq!(
            report.totp_remaining_seconds,
            Some(24),
            "countdown attached"
        );

        let status = format_autofill_status_badge(&report);
        assert!(
            status.contains("自動入力") && status.contains("24"),
            "status badge includes autofill confirmation and tabular countdown: {status}"
        );

        let rejected_raw = r#"{"applied":false,"fields":{"username":false,"password":false,"totp":false},"rejection_reason":"dom_origin_mismatch"}"#;
        let rejected = parse_autofill_report_json(rejected_raw, false, None).unwrap();
        assert!(!rejected.applied, "rejected report is not applied");
        assert_eq!(
            rejected.rejection_reason.as_deref(),
            Some("dom_origin_mismatch"),
            "rejection reason preserved"
        );
    }
}
