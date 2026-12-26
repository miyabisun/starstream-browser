//! Integration tests against a local mock Vaultwarden HTTP server (Prelogin -> Token -> Sync -> Match -> TOTP -> Lock).

use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::Arc,
    thread,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use rsa::{Oaep, PrivateKey, pkcs8::EncodePrivateKey};
use sha1::Sha1;
use starstream_browser::vaultwarden::{
    KdfConfig, OriginMatchKind, SecretString, SymmetricKey, SyncCipher, SyncFolder, SyncLogin,
    SyncOrganization, SyncPayload, SyncProfile, SyncUri, VaultError, VaultSessionResumeMaterial,
    VaultwardenClient, VaultwardenVault, derive_master_key, derive_master_password_hash,
    encrypt_cose_type7_bytes, encrypt_type2, stretch_master_key,
};
use zeroize::Zeroizing;

use starstream_browser::{
    controller::{AppController, InMemoryVaultSessionStore, VaultSessionStore},
    theme::SystemAppearance,
    workspace::WindowId,
};

const MAC_A: [u8; 16] = [0x11; 16];

enum RefreshSync {
    Normal,
    Unavailable,
    Payload(String),
}

struct MockAccountFixture {
    refresh_sync: RefreshSync,
    email: String,
    expected_password_hash: String,
    prelogin_json: String,
    token_json: String,
    sync_json: String,
}

fn build_personal_cipher(user_key: &SymmetricKey) -> SyncCipher {
    let per_cipher_key = SymmetricKey::aes256_cbc_hmac([0x77; 32], [0x88; 32]);
    let enc_per_cipher_key =
        encrypt_type2(&per_cipher_key.to_encoded_bytes(), &[0x03; 16], user_key)
            .expect("enc cipher key");

    SyncCipher {
        id: "cipher-personal".into(),
        cipher_type: 1,
        folder_id: Some("folder-personal".into()),
        name: Some(encrypt_type2(b"Example Personal", &[0x10; 16], &per_cipher_key).expect("name")),
        key: Some(enc_per_cipher_key),
        organization_id: None,
        deleted_date: None,
        login: Some(SyncLogin {
            username: Some(
                encrypt_type2(b"alice@personal.example", &[0x11; 16], &per_cipher_key)
                    .expect("user"),
            ),
            password: Some(
                encrypt_type2(b"personal-s3cret!", &[0x12; 16], &per_cipher_key).expect("pw"),
            ),
            totp: Some(
                encrypt_type2(
                    b"otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&period=30",
                    &[0x13; 16],
                    &per_cipher_key,
                )
                .expect("totp"),
            ),
            uris: Some(vec![
                SyncUri {
                    uri: Some(
                        encrypt_type2(
                            b"https://www.example.co.jp/login",
                            &[0x14; 16],
                            &per_cipher_key,
                        )
                        .expect("uri"),
                    ),
                    match_mode: None,
                },
                SyncUri {
                    uri: Some(
                        encrypt_type2(b"javascript:alert('xss')", &[0x15; 16], &per_cipher_key)
                            .expect("dangerous uri"),
                    ),
                    match_mode: None,
                },
            ]),
        }),
    }
}

fn build_org_and_trashed_ciphers(
    user_key: &SymmetricKey,
    org_key: &SymmetricKey,
) -> Vec<SyncCipher> {
    vec![
        SyncCipher {
            id: "cipher-work-org".into(),
            cipher_type: 1,
            folder_id: Some("folder-work".into()),
            name: Some(encrypt_type2(b"Example Work SSO", &[0x20; 16], org_key).expect("name")),
            key: None,
            organization_id: Some("org-starstream".into()),
            deleted_date: None,
            login: Some(SyncLogin {
                username: Some(
                    encrypt_type2(b"alice@corp.example", &[0x21; 16], org_key).expect("user"),
                ),
                password: Some(encrypt_type2(b"corp-pass-999!", &[0x22; 16], org_key).expect("pw")),
                totp: None,
                uris: Some(vec![SyncUri {
                    uri: Some(
                        encrypt_type2(b"https://sso.example.co.jp/auth", &[0x23; 16], org_key)
                            .expect("uri"),
                    ),
                    match_mode: Some(0),
                }]),
            }),
        },
        SyncCipher {
            id: "cipher-trashed".into(),
            cipher_type: 1,
            folder_id: Some("folder-work".into()),
            name: Some(encrypt_type2(b"Trashed Login", &[0x30; 16], user_key).expect("name")),
            key: None,
            organization_id: None,
            deleted_date: Some("2026-12-01T00:00:00Z".into()),
            login: None,
        },
    ]
}

fn build_fixture(email: &str, master_password: &str, kdf: KdfConfig) -> MockAccountFixture {
    let master_key = derive_master_key(master_password, email, kdf).expect("derive master key");
    let expected_hash = derive_master_password_hash(&master_key, master_password);
    let stretched = stretch_master_key(&master_key);

    let user_key = SymmetricKey::aes256_cbc_hmac([0x21; 32], [0x42; 32]);
    let enc_user_key =
        encrypt_type2(&user_key.to_encoded_bytes(), &[0x01; 16], &stretched).expect("enc user key");

    let mut rng = rand::rng();
    let rsa_priv = PrivateKey::new(&mut rng, 2048).expect("rsa keygen");
    let rsa_pub = rsa_priv.to_public_key();
    let rsa_der = rsa_priv.to_pkcs8_der().expect("pkcs8 der");
    let enc_priv_key =
        encrypt_type2(rsa_der.as_bytes(), &[0x02; 16], &user_key).expect("enc rsa priv");

    let org_key = SymmetricKey::aes256_cbc_hmac([0x55; 32], [0x66; 32]);
    let enc_org_bytes = rsa_pub
        .encrypt(&mut rng, Oaep::<Sha1>::new(), &org_key.to_encoded_bytes())
        .expect("rsa oaep encrypt");
    let enc_org_key = format!("4.{}", B64.encode(enc_org_bytes));

    let folders = vec![
        SyncFolder {
            id: "folder-work".into(),
            name: Some(encrypt_type2(b"Work", &[0x04; 16], &user_key).expect("enc folder")),
        },
        SyncFolder {
            id: "folder-personal".into(),
            name: Some(encrypt_type2(b"Personal", &[0x05; 16], &user_key).expect("enc folder")),
        },
    ];

    let mut ciphers = vec![build_personal_cipher(&user_key)];
    ciphers.extend(build_org_and_trashed_ciphers(&user_key, &org_key));

    let (kdf_code, kdf_iters, kdf_mem, kdf_par) = match kdf {
        KdfConfig::Pbkdf2Sha256 { iterations } => (0_u8, iterations, None, None),
        KdfConfig::Argon2id {
            iterations,
            memory_mib,
            parallelism,
        } => (1_u8, iterations, Some(memory_mib), Some(parallelism)),
    };

    let prelogin_json = serde_json::to_string(&serde_json::json!({
        "kdf": kdf_code,
        "kdfIterations": kdf_iters,
        "kdfMemory": kdf_mem,
        "kdfParallelism": kdf_par,
    }))
    .expect("prelogin json");

    let token_json = serde_json::to_string(&serde_json::json!({
        "access_token": "mock-bearer-token-secret", "refresh_token":"initial-refresh-secret",
        "token_type": "Bearer",
        "expires_in": 3600,
        "Key": enc_user_key,
        "Kdf": kdf_code,
        "KdfIterations": kdf_iters,
        "KdfMemory": kdf_mem,
        "KdfParallelism": kdf_par,
    }))
    .expect("token json");

    let payload = SyncPayload {
        profile: SyncProfile {
            id: Some("user-1".into()),
            email: email.into(),
            key: Some(enc_user_key),
            private_key: Some(enc_priv_key),
            account_keys: None,
            organizations: vec![SyncOrganization {
                id: "org-starstream".into(),
                key: Some(enc_org_key),
            }],
            kdf: Some(kdf_code),
            kdf_iterations: Some(kdf_iters),
            kdf_memory: kdf_mem,
            kdf_parallelism: kdf_par,
        },
        folders,
        ciphers,
    };
    let sync_json = serde_json::to_string(&payload).expect("sync json");

    MockAccountFixture {
        email: email.trim().to_lowercase(),
        expected_password_hash: (*expected_hash).clone(),
        prelogin_json,
        token_json,
        sync_json,
        refresh_sync: RefreshSync::Normal,
    }
}

fn mock_token(
    fixture: &MockAccountFixture,
    body_str: &str,
    rotated: &mut bool,
) -> (&'static str, String) {
    let params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(body_str.as_bytes())
            .into_owned()
            .collect();
    let grant_ok = params.get("grant_type").map(String::as_str) == Some("password");
    let user_ok = params.get("username").map(String::as_str) == Some(fixture.email.as_str());
    let pw_ok =
        params.get("password").map(String::as_str) == Some(fixture.expected_password_hash.as_str());
    if params["grant_type"] == "refresh_token"
        && !*rotated
        && params["refresh_token"] == "initial-refresh-secret"
        && params["client_id"] == "desktop"
        && !params["deviceIdentifier"].is_empty()
        && !params["deviceType"].is_empty()
        && !params["deviceName"].is_empty()
    {
        *rotated = true;
        (
            "200 OK",
            r#"{"access_token":"fresh-access","refresh_token":"rotated-refresh-secret"}"#.into(),
        )
    } else if params["grant_type"] == "refresh_token"
        && *rotated
        && params["refresh_token"] == "rotated-refresh-secret"
        && matches!(fixture.refresh_sync, RefreshSync::Unavailable)
    {
        ("200 OK", r#"{"access_token":"retry-access"}"#.into())
    } else if params["grant_type"] == "refresh_token" && params["refresh_token"] == "retain-me" {
        ("200 OK", r#"{"access_token":"fresh-access"}"#.into())
    } else if grant_ok && user_ok && pw_ok {
        ("200 OK", fixture.token_json.clone())
    } else {
        (
            "400 Bad Request",
            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#
                .into(),
        )
    }
}

fn spawn_mock_vaultwarden_server(fixture: Arc<MockAccountFixture>, max_requests: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    thread::spawn(move || {
        let mut rotated = false;
        for _ in 0..max_requests {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                continue;
            }
            let parts: Vec<&str> = request_line.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }
            let method = parts[0].to_owned();
            let path = parts[1].to_owned();

            let mut content_length = 0_usize;
            let mut auth_header = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, val)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = val.trim().parse().unwrap_or(0);
                    } else if name.eq_ignore_ascii_case("authorization") {
                        auth_header = val.trim().to_owned();
                    }
                }
            }

            let mut body = vec![0_u8; content_length];
            if content_length > 0 {
                reader.read_exact(&mut body).expect("read body");
            }
            let body_str = String::from_utf8_lossy(&body);

            let (status, resp_body) = match (method.as_str(), path.as_str()) {
                ("POST", "/identity/accounts/prelogin") => {
                    ("200 OK", fixture.prelogin_json.clone())
                }
                ("POST", "/identity/connect/token") => {
                    mock_token(&fixture, &body_str, &mut rotated)
                }
                ("GET", "/api/sync") => {
                    if auth_header == "Bearer fresh-access" {
                        match &fixture.refresh_sync {
                            RefreshSync::Normal => ("200 OK", fixture.sync_json.clone()),
                            RefreshSync::Unavailable => ("503 Service Unavailable", "{}".into()),
                            RefreshSync::Payload(body) => ("200 OK", body.clone()),
                        }
                    } else if auth_header == "Bearer mock-bearer-token-secret"
                        || auth_header == "Bearer retry-access"
                    {
                        ("200 OK", fixture.sync_json.clone())
                    } else {
                        ("401 Unauthorized", r#"{"error":"unauthorized"}"#.into())
                    }
                }
                _ => ("404 Not Found", r#"{"error":"not_found"}"#.into()),
            };

            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
    });

    format!("http://{addr}")
}

fn verify_unlocked_vault_behavior(vault: &mut VaultwardenVault) {
    let vault_dbg = format!("{vault:?}");
    assert!(
        !vault_dbg.contains("mock-bearer-token-secret") && !vault_dbg.contains("personal-s3cret!"),
        "vault Debug output must remain redacted"
    );

    let matches = vault
        .candidates_for_url("https://app.example.co.jp/settings", Some("Work"))
        .unwrap();
    assert_eq!(matches.len(), 2, "both eTLD+1 items match https page");
    assert_eq!(
        matches[0].item.cipher_id, "cipher-work-org",
        "preferred folder item ranks first"
    );
    assert!(
        matches[0].preferred_folder_matched,
        "preferred folder flag set on Work item"
    );
    assert_eq!(
        matches[0]
            .item
            .password
            .as_ref()
            .map(SecretString::expose_secret),
        Some("corp-pass-999!"),
        "RSA-OAEP organization cipher decrypted accurately"
    );
    assert_eq!(
        matches[1].item.cipher_id, "cipher-personal",
        "non-preferred folder item ranks second"
    );
    assert_eq!(
        matches[1].item.uris.len(),
        1,
        "dangerous javascript: URI stripped from synced Login item"
    );
    assert_eq!(
        matches[1]
            .item
            .generate_totp_at(59)
            .unwrap()
            .expect("totp present")
            .code,
        "287082",
        "decrypted TOTP seed generates RFC 6238 code"
    );

    let exact = vault
        .candidates_for_url("https://www.example.co.jp/account", None)
        .unwrap();
    assert_eq!(
        exact[0].item.cipher_id, "cipher-personal",
        "exact origin ranks ahead of sibling subdomain"
    );
    assert_eq!(
        exact[0].match_kind,
        OriginMatchKind::ExactOrigin,
        "exact origin match tier reported"
    );

    let http_downgrade = vault
        .candidates_for_url("http://www.example.co.jp/login", Some("Work"))
        .unwrap();
    assert!(
        http_downgrade.is_empty(),
        "HTTPS credentials must never be offered on plaintext HTTP pages"
    );

    assert!(
        vault
            .verify_autofill_target("cipher-personal", "https://www.example.co.jp/login")
            .is_ok(),
        "origin re-verification passes on matching HTTPS origin"
    );
    assert_eq!(
        vault
            .verify_autofill_target("cipher-personal", "http://www.example.co.jp/login")
            .unwrap_err(),
        VaultError::OriginMismatch,
        "origin re-verification blocks HTTP downgrade right before autofill"
    );
    assert_eq!(
        vault
            .verify_autofill_target("cipher-personal", "https://phishing.evil.example/login")
            .unwrap_err(),
        VaultError::OriginMismatch,
        "origin re-verification blocks cross-origin redirect right before autofill"
    );

    vault.lock();
    assert!(!vault.is_unlocked(), "vault transitions to locked");
    assert_eq!(vault.item_count(), 0, "unlocked items cleared from memory");
    assert_eq!(
        vault
            .candidates_for_url("https://www.example.co.jp/", None)
            .unwrap_err(),
        VaultError::Locked,
        "locked vault refuses candidate queries"
    );
}

#[test]
fn unlocks_pbkdf2_and_argon2id_over_mock_http_and_enforces_origin_totp_and_lock() {
    for kdf in [
        KdfConfig::Pbkdf2Sha256 { iterations: 2_000 },
        KdfConfig::Argon2id {
            iterations: 1,
            memory_mib: 16,
            parallelism: 1,
        },
    ] {
        let fixture = Arc::new(build_fixture(
            "Alice@Example.com",
            "master-horse-staple",
            kdf,
        ));
        let base_url = spawn_mock_vaultwarden_server(Arc::clone(&fixture), 8);
        let client = VaultwardenClient::new(&base_url).unwrap();

        let mut vault = VaultwardenVault::new();
        assert!(!vault.is_unlocked(), "vault starts locked");

        let bad = vault.unlock(
            &client,
            "Alice@Example.com",
            Zeroizing::new("wrong-password".into()),
            None,
        );
        assert!(
            matches!(bad, Err(VaultError::Unauthorized(_))),
            "wrong master password must fail with Unauthorized"
        );
        assert!(!vault.is_unlocked(), "failed unlock leaves vault locked");

        let count = vault
            .unlock(
                &client,
                "Alice@Example.com",
                Zeroizing::new("master-horse-staple".into()),
                None,
            )
            .unwrap();
        assert_eq!(count, 2, "2 active Login items decrypted");
        assert!(vault.is_unlocked(), "vault reports unlocked");

        let resume = vault.take_resume_material().unwrap();
        let bytes = resume.to_bytes().unwrap();
        assert!(!format!("{resume:?}").contains("initial-refresh-secret"));
        for secret in [
            "master-horse-staple",
            "mock-bearer-token-secret",
            "personal-s3cret!",
        ] {
            assert!(!std::str::from_utf8(&bytes).unwrap().contains(secret));
        }
        let restored =
            starstream_browser::vaultwarden::VaultSessionResumeMaterial::from_bytes(&bytes)
                .unwrap();
        let outcome = client.refresh_and_sync(&restored);
        let mut fresh = outcome.result.unwrap();
        let rotated = outcome.updated_resume.unwrap();
        assert!(
            std::str::from_utf8(&rotated.to_bytes().unwrap())
                .unwrap()
                .contains("rotated-refresh-secret")
        );
        verify_unlocked_vault_behavior(&mut fresh);
        assert!(matches!(
            client.refresh_and_sync(&rotated).result,
            Err(VaultError::SessionExpired)
        ));
        verify_unlocked_vault_behavior(&mut vault);
    }
}

#[test]
fn controller_round_trips_login_through_store_and_resumes_without_token_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let store = InMemoryVaultSessionStore::default();
    let mut fixture = build_fixture(
        "alice@example.com",
        "master-secret",
        KdfConfig::Pbkdf2Sha256 { iterations: 2000 },
    );
    fixture.token_json = fixture
        .token_json
        .replace("initial-refresh-secret", "retain-me");
    let server = spawn_mock_vaultwarden_server(Arc::new(fixture), 5);
    let mut c = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
    c.set_session_device_binding(Some(MAC_A));
    c.set_session_store(Box::new(store.clone()));
    c.bootstrap_initial_window();
    c.submit_vault_unlock(
        WindowId(1),
        &server,
        "alice@example.com",
        Zeroizing::new("master-secret".into()),
        None,
    );
    assert!(c.vault().is_unlocked());
    drop(c);
    let before = store.load().unwrap().unwrap();
    let unseal = |bytes: &[u8]| {
        VaultSessionResumeMaterial::open_for_device(bytes, &MAC_A)
            .unwrap()
            .to_bytes()
            .unwrap()
    };
    let disk = std::fs::read_to_string(&path).unwrap();
    for secret in [
        "master-secret",
        "retain-me",
        "mock-bearer-token-secret",
        "personal-s3cret!",
        "ISEhISEh",
        "refresh_token",
        "user_key",
    ] {
        assert!(!disk.contains(secret), "session data found on disk");
    }
    let mut c = AppController::load_from_disk(path, SystemAppearance::Dark);
    c.set_session_device_binding(Some(MAC_A));
    c.set_session_store(Box::new(store.clone()));
    c.bootstrap_initial_window();
    let (job, client, resume) = c.start_async_vault_restore().unwrap();
    c.finish_async_vault_restore(job, client.refresh_and_sync(&resume));
    assert_eq!(c.vault().item_count(), 2);
    let after = store.load().unwrap().unwrap();
    assert_ne!(before, after, "each save needs a fresh nonce");
    assert!(
        unseal(&after) == unseal(&before),
        "refresh without rotation must retain credentials"
    );
    c.begin_vault_unlock(
        WindowId(1),
        "https://other.example.com",
        "alice@example.com",
        "pw".to_owned(),
    )
    .unwrap();
    assert!(!c.vault().is_unlocked() && store.load().unwrap().is_none());
}

#[test]
fn rejects_non_loopback_plaintext_http_vaultwarden_server() {
    let err = VaultwardenClient::new("http://vault.example.com").unwrap_err();
    assert!(
        matches!(err, VaultError::InsecureServerUrl(_)),
        "remote plaintext HTTP Vaultwarden URL must be rejected"
    );
    assert!(
        VaultwardenClient::new("https://vault.bitwarden.com").is_ok(),
        "default HTTPS Bitwarden URL is accepted"
    );
}

#[test]
fn unlocks_argon2id_when_token_and_sync_omit_kdf_and_matches_schemeless_uris() {
    let kdf = KdfConfig::Argon2id {
        iterations: 1,
        memory_mib: 16,
        parallelism: 1,
    };
    let mut fixture = build_fixture("Bob@Example.com", "argon2-omitted-kdf-pass", kdf);

    // Real-world Vaultwarden /connect/token and /api/sync often omit KDF fields entirely,
    // or leave null KDF code alongside stale iteration fields.
    let token_val: serde_json::Value = serde_json::from_str(&fixture.token_json).unwrap();
    fixture.token_json = serde_json::to_string(&serde_json::json!({
        "access_token": token_val["access_token"],
        "token_type": "Bearer",
        "expires_in": 3600,
        "Key": token_val["Key"],
    }))
    .unwrap();

    let mut sync_payload: SyncPayload = serde_json::from_str(&fixture.sync_json).unwrap();
    sync_payload.profile.kdf = None;
    sync_payload.profile.kdf_iterations = None;
    sync_payload.profile.kdf_memory = None;
    sync_payload.profile.kdf_parallelism = None;

    // Also attach a schemeless Login URI (`portal.example.co.jp/login` and `localhost:3000/dev`)
    // encrypted under the user key `[0x21; 32]` / `[0x42; 32]` used in `build_fixture`.
    let user_key = SymmetricKey::aes256_cbc_hmac([0x21; 32], [0x42; 32]);
    sync_payload.ciphers.push(SyncCipher {
        id: "cipher-schemeless".into(),
        cipher_type: 1,
        folder_id: None,
        name: Some(encrypt_type2(b"Schemeless Portal", &[0x41; 16], &user_key).unwrap()),
        key: None,
        organization_id: None,
        deleted_date: None,
        login: Some(SyncLogin {
            username: Some(encrypt_type2(b"bob", &[0x42; 16], &user_key).unwrap()),
            password: Some(encrypt_type2(b"bob-pw", &[0x43; 16], &user_key).unwrap()),
            totp: None,
            uris: Some(vec![
                SyncUri {
                    uri: Some(
                        encrypt_type2(b"portal.example.co.jp/login", &[0x44; 16], &user_key)
                            .unwrap(),
                    ),
                    match_mode: None,
                },
                SyncUri {
                    uri: Some(
                        encrypt_type2(b"localhost:3000/dev", &[0x45; 16], &user_key).unwrap(),
                    ),
                    match_mode: None,
                },
            ]),
        }),
    });
    fixture.sync_json = serde_json::to_string(&sync_payload).unwrap();

    let base_url = spawn_mock_vaultwarden_server(Arc::new(fixture), 4);
    let client = VaultwardenClient::new(&base_url).unwrap();
    let mut vault = VaultwardenVault::new();

    let count = vault
        .unlock(
            &client,
            "Bob@Example.com",
            Zeroizing::new("argon2-omitted-kdf-pass".into()),
            None,
        )
        .unwrap();
    assert_eq!(
        count, 3,
        "Argon2id unlock must preserve prelogin_kdf when token and profile omit kdf"
    );

    let https_candidates = vault
        .candidates_for_url("https://portal.example.co.jp/login", None)
        .unwrap();
    assert!(
        https_candidates
            .iter()
            .any(|m| m.item.cipher_id == "cipher-schemeless"),
        "schemeless domain URI matches HTTPS page"
    );

    let localhost_candidates = vault
        .candidates_for_url("http://localhost:3000/dev", None)
        .unwrap();
    assert_eq!(
        localhost_candidates.len(),
        1,
        "schemeless localhost:3000 URI matches HTTP loopback page"
    );
    assert_eq!(
        localhost_candidates[0].item.cipher_id, "cipher-schemeless",
        "matched schemeless loopback cipher"
    );
}

fn assert_bitwarden_client_headers(headers: &std::collections::HashMap<String, String>) -> bool {
    let client_name = headers.get("bitwarden-client-name").map(String::as_str);
    let client_ver = headers.get("bitwarden-client-version").map(String::as_str);
    let dev_type = headers.get("device-type").map(String::as_str);
    let ua = headers.get("user-agent").map_or("", String::as_str);
    client_name == Some("desktop")
        && client_ver == Some("2026.11.5")
        && matches!(dev_type, Some("6" | "7" | "8"))
        && ua.contains("Mozilla/5.0")
        && ua.contains("Chrome/")
}

#[test]
fn sends_desktop_client_version_headers_and_stable_device_id_against_vaultwarden_1_38_server() {
    let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 2_000 };
    let fixture = Arc::new(build_fixture(
        "HeaderCheck@Example.com",
        "header-master-pass",
        kdf,
    ));
    let expected_device_id = uuid::Uuid::new_v4();
    let expected_dev_str = expected_device_id.to_string();

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let fixture_bg = Arc::clone(&fixture);

    let server_handle = thread::spawn(move || {
        let mut observed_device_ids = Vec::new();
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut req_line = String::new();
            reader.read_line(&mut req_line).expect("read req line");
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            let (method, path) = (parts[0].to_owned(), parts[1].to_owned());

            let mut content_len = 0_usize;
            let mut headers = std::collections::HashMap::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, val)) = line.split_once(':') {
                    let lower = name.trim().to_ascii_lowercase();
                    let trimmed = val.trim().to_owned();
                    if lower == "content-length" {
                        content_len = trimmed.parse().unwrap_or(0);
                    }
                    headers.insert(lower, trimmed);
                }
            }

            let mut body = vec![0_u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body).expect("read body");
            }
            let body_str = String::from_utf8_lossy(&body);

            let (status, resp_body) = if assert_bitwarden_client_headers(&headers) {
                match (method.as_str(), path.as_str()) {
                    ("POST", "/identity/accounts/prelogin") => {
                        ("200 OK", fixture_bg.prelogin_json.clone())
                    }
                    ("POST", "/identity/connect/token") => {
                        let params: std::collections::HashMap<String, String> =
                            url::form_urlencoded::parse(body_str.as_bytes())
                                .into_owned()
                                .collect();
                        if let Some(did) = params.get("deviceIdentifier") {
                            observed_device_ids.push(did.clone());
                        }
                        ("200 OK", fixture_bg.token_json.clone())
                    }
                    ("GET", "/api/sync") => ("200 OK", fixture_bg.sync_json.clone()),
                    _ => ("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
                }
            } else {
                (
                    "400 Bad Request",
                    r#"{"error":"version_header_missing","error_description":"No client version header found"}"#.to_owned(),
                )
            };

            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
        observed_device_ids
    });

    let base_url = format!("http://{addr}");
    let client = VaultwardenClient::new_with_device_id(&base_url, expected_device_id).unwrap();
    let mut vault = VaultwardenVault::new();
    let count = vault
        .unlock(
            &client,
            "HeaderCheck@Example.com",
            Zeroizing::new("header-master-pass".into()),
            None,
        )
        .expect("unlock must succeed against Vaultwarden 1.38+ requiring Bitwarden-Client-Version");
    assert_eq!(count, 2, "2 active Login items decrypted");
    let observed_ids = server_handle.join().expect("join mock server");
    assert_eq!(
        observed_ids,
        vec![expected_dev_str],
        "connect/token must send persisted vault_device_id"
    );
}

fn spawn_two_factor_mock_server(
    fixture: Arc<MockAccountFixture>,
) -> (
    String,
    thread::JoinHandle<Vec<std::collections::HashMap<String, String>>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = thread::spawn(move || {
        let mut token_attempts: Vec<std::collections::HashMap<String, String>> = Vec::new();
        for _ in 0..5 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                continue;
            }
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            let (method, path) = (parts[0].to_owned(), parts[1].to_owned());
            let mut content_len = 0_usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, val)) = line.split_once(':')
                    && name.trim().eq_ignore_ascii_case("content-length")
                {
                    content_len = val.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0_u8; content_len];
            if content_len > 0 {
                reader.read_exact(&mut body).expect("read body");
            }
            let body_str = String::from_utf8_lossy(&body);

            let (status, resp_body) = match (method.as_str(), path.as_str()) {
                ("POST", "/identity/accounts/prelogin") => {
                    ("200 OK", fixture.prelogin_json.clone())
                }
                ("POST", "/identity/connect/token") => {
                    let params: std::collections::HashMap<String, String> =
                        url::form_urlencoded::parse(body_str.as_bytes())
                            .into_owned()
                            .collect();
                    let user_ok =
                        params.get("username").map(String::as_str) == Some(fixture.email.as_str());
                    let pw_ok = params.get("password").map(String::as_str)
                        == Some(fixture.expected_password_hash.as_str());
                    let tfa_tok = params.get("twoFactorToken").map(String::as_str);
                    let tfa_prov = params.get("twoFactorProvider").map(String::as_str);
                    token_attempts.push(params.clone());

                    if !user_ok || !pw_ok {
                        (
                            "400 Bad Request",
                            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#.to_owned(),
                        )
                    } else if tfa_tok.is_none() {
                        (
                            "400 Bad Request",
                            r#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["7","1"],"TwoFactorProviders2":{"1":{"Email":"t***@example.com"},"7":{}}}"#.to_owned(),
                        )
                    } else if tfa_tok == Some("482910") && tfa_prov == Some("1") {
                        ("200 OK", fixture.token_json.clone())
                    } else {
                        (
                            "400 Bad Request",
                            r#"{"error":"invalid_grant","ErrorModel":{"Message":"Invalid token.","Object":"error"}}"#.to_owned(),
                        )
                    }
                }
                ("GET", "/api/sync") => ("200 OK", fixture.sync_json.clone()),
                _ => ("404 Not Found", r#"{"error":"not_found"}"#.to_owned()),
            };

            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.flush();
        }
        token_attempts
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn unlocks_across_two_factor_challenge_when_ui_clears_password_and_selects_email_provider() {
    use starstream_browser::{
        controller::{AppController, VaultConnectionMode},
        theme::SystemAppearance,
        ui_state::ActiveOverlay,
        workspace::WindowId,
    };

    let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 2_000 };
    let fixture = Arc::new(build_fixture(
        "TwoFactor@Example.com",
        "two-factor-master-secret",
        kdf,
    ));
    let (base_url, server_handle) = spawn_two_factor_mock_server(fixture);
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.json");
    let mut ctrl = AppController::load_from_disk(state_path.clone(), SystemAppearance::Dark);
    ctrl.bootstrap_initial_window();
    let win = WindowId(1);
    ctrl.open_overlay(win, ActiveOverlay::VaultUnlockSheet);

    // 1st submission: master password entered, 2FA empty -> server challenges with TwoFactorRequired.
    ctrl.submit_vault_unlock_with_mode(
        win,
        VaultConnectionMode::Custom,
        &base_url,
        "TwoFactor@Example.com",
        Zeroizing::new("two-factor-master-secret".into()),
        None,
    );
    let vm_tfa = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
    assert!(
        !vm_tfa.vault.is_unlocked,
        "vault must remain locked until 2FA code is verified"
    );
    assert!(
        vm_tfa.vault.needs_two_factor,
        "view model exposes needs_two_factor after TwoFactorRequired"
    );
    let disk_during_tfa = std::fs::read_to_string(&state_path).unwrap_or_default();
    assert!(
        !disk_during_tfa.contains("two-factor-master-secret"),
        "master password must never be written to state.json during 2FA wait"
    );

    // 2nd submission: UI cleared password field (`""`), user enters only 6-digit 2FA code.
    ctrl.submit_vault_unlock_with_mode(
        win,
        VaultConnectionMode::Custom,
        &base_url,
        "TwoFactor@Example.com",
        Zeroizing::new(String::new()),
        Some("482910"),
    );
    let vm_unlocked = ctrl.build_window_view_model(win, 1280.0, 800.0).unwrap();
    assert!(
        vm_unlocked.vault.is_unlocked,
        "2nd submission with empty password field and 6-digit 2FA code must unlock vault, overlay_error={:?}",
        vm_unlocked.overlay_error
    );
    assert_eq!(
        vm_unlocked.vault.item_count, 2,
        "2 active Login items decrypted after 2FA continuation"
    );
    assert!(
        !vm_unlocked.vault.needs_two_factor,
        "needs_two_factor cleared upon successful unlock"
    );
    assert_eq!(
        vm_unlocked.active_overlay, "none",
        "unlock sheet closes upon successful 2FA unlock"
    );

    let attempts = server_handle.join().expect("join mock 2fa server");
    assert_eq!(attempts.len(), 2, "2 connect/token requests issued");
    assert_eq!(
        attempts[0].get("deviceIdentifier"),
        attempts[1].get("deviceIdentifier"),
        "both 2FA requests must carry identical deviceIdentifier"
    );
    assert_eq!(
        attempts[1].get("twoFactorProvider").map(String::as_str),
        Some("1"),
        "2nd request must send extracted Email OTP twoFactorProvider=1"
    );
    assert_eq!(
        attempts[1].get("twoFactorToken").map(String::as_str),
        Some("482910"),
        "2nd request must send submitted 6-digit twoFactorToken"
    );
}

fn saved_session(
    key: &SymmetricKey,
    refresh_sync: RefreshSync,
    requests: usize,
) -> (tempfile::TempDir, InMemoryVaultSessionStore) {
    let email = "alice@example.com";
    let password = "master-secret";
    let master = derive_master_key(
        password,
        email,
        KdfConfig::Pbkdf2Sha256 { iterations: 2000 },
    )
    .unwrap();
    let wrapped = encrypt_type2(
        &key.to_encoded_bytes(),
        &[1; 16],
        &stretch_master_key(&master),
    )
    .unwrap();
    let fixture = MockAccountFixture {
        email: email.into(),
        expected_password_hash: derive_master_password_hash(&master, password).to_string(),
        prelogin_json: r#"{"kdf":0,"kdfIterations":2000}"#.into(),
        token_json: serde_json::json!({
            "access_token": "mock-bearer-token-secret",
            "refresh_token": "initial-refresh-secret",
            "Key": wrapped,
        })
        .to_string(),
        sync_json: serde_json::json!({"profile":{"email":email}}).to_string(),
        refresh_sync,
    };
    let server = spawn_mock_vaultwarden_server(Arc::new(fixture), requests);
    let dir = tempfile::tempdir().unwrap();
    let store = InMemoryVaultSessionStore::default();
    let mut c = AppController::new_in_memory(dir.path().join("state.json"), SystemAppearance::Dark);
    c.set_session_device_binding(Some(MAC_A));
    c.set_session_store(Box::new(store.clone()));
    c.bootstrap_initial_window();
    c.submit_vault_unlock(
        WindowId(1),
        &server,
        email,
        Zeroizing::new(password.into()),
        None,
    );
    assert!(c.vault().is_unlocked());
    (dir, store)
}

fn restart(dir: &tempfile::TempDir, store: &InMemoryVaultSessionStore) -> AppController {
    let mut c =
        AppController::load_from_disk(dir.path().join("state.json"), SystemAppearance::Dark);
    c.set_session_device_binding(Some(MAC_A));
    c.set_session_store(Box::new(store.clone()));
    c.bootstrap_initial_window();
    c
}

#[test]
fn restore_rotation_survives_sync_503_unless_locked() {
    for lock in [false, true] {
        let (dir, store) = saved_session(
            &SymmetricKey::aes256_cbc_hmac([1; 32], [2; 32]),
            RefreshSync::Unavailable,
            if lock { 5 } else { 7 },
        );
        let mut c = restart(&dir, &store);
        let (id, client, resume) = c.start_async_vault_restore().unwrap();
        let outcome = client.refresh_and_sync(&resume);
        assert!(matches!(&outcome.result, Err(VaultError::Network(msg)) if msg.contains("503")));
        assert!(outcome.updated_resume.is_some());
        if lock {
            c.lock_vault(None);
        }
        c.finish_async_vault_restore(id, outcome);
        assert!(!c.vault().is_unlocked());
        if lock {
            assert!(store.load().unwrap().is_none());
            continue;
        }
        drop(c);
        let mut c = restart(&dir, &store);
        let (id, client, resume) = c.start_async_vault_restore().unwrap();
        let record: serde_json::Value =
            serde_json::from_slice(&resume.to_bytes().unwrap()).unwrap();
        assert_eq!(record["refresh_token"], "rotated-refresh-secret");
        c.finish_async_vault_restore(id, client.refresh_and_sync(&resume));
        assert!(c.vault().is_unlocked());
        assert_eq!(c.vault().item_count(), 0);
    }
}

fn empty_vault_session(requests: usize) -> (tempfile::TempDir, InMemoryVaultSessionStore) {
    saved_session(
        &SymmetricKey::aes256_cbc_hmac([1; 32], [2; 32]),
        RefreshSync::Payload(
            serde_json::json!({
                "profile": {"email": "alice@example.com", "privateKey": null, "accountKeys": null},
                "folders": [], "ciphers": []
            })
            .to_string(),
        ),
        requests,
    )
}

#[test]
fn genuine_empty_vault_restores_and_unlocks() {
    let (dir, store) = empty_vault_session(5);
    let mut c = restart(&dir, &store);
    let (id, client, resume) = c.start_async_vault_restore().unwrap();
    let result = client.refresh_and_sync(&resume);
    assert_eq!(result.result.as_ref().unwrap().item_count(), 0);
    c.finish_async_vault_restore(id, result);
    assert!(c.vault().is_unlocked() && c.vault().item_count() == 0);
    assert!(store.load().unwrap().is_some());
}

#[test]
fn empty_vault_rejects_corrupt_serialized_key_and_commitment() {
    let (dir, store) = empty_vault_session(3);
    let mut c = restart(&dir, &store);
    let (_, _, resume) = c.start_async_vault_restore().unwrap();
    let mut record: serde_json::Value =
        serde_json::from_slice(&resume.to_bytes().unwrap()).unwrap();
    let mut key = B64.decode(record["user_key"].as_str().unwrap()).unwrap();
    key[0] ^= 1;
    let original = record["user_key"].take();
    record["user_key"] = B64.encode(key).into();
    let reject = |record: &serde_json::Value| {
        assert!(matches!(
            VaultSessionResumeMaterial::from_bytes(&serde_json::to_vec(record).unwrap()),
            Err(VaultError::Crypto(_) | VaultError::SessionExpired)
        ));
    };
    reject(&record);
    record["user_key"] = original;
    record["user_key_sha256"] = "0".repeat(64).into();
    reject(&record);
    record.as_object_mut().unwrap().remove("user_key_sha256");
    reject(&record);
}

#[test]
fn empty_vault_deletes_tampered_or_migrated_session_without_prompting() {
    let (dir, store) = empty_vault_session(3);
    let original = store.load().unwrap().unwrap();
    let resume = VaultSessionResumeMaterial::open_for_device(&original, &MAC_A).unwrap();
    let bytes = resume.to_bytes().unwrap();
    let key = B64.encode(SymmetricKey::aes256_cbc_hmac([1; 32], [2; 32]).to_encoded_bytes());
    let offset = bytes
        .windows(key.len())
        .position(|w| w == key.as_bytes())
        .unwrap();
    let mut damaged = original.clone();
    // AQEB -> AAEB flips one bit of the first decoded byte and preserves Base64 validity.
    assert!(key.starts_with("AQEB"));
    damaged[4 + 12 + offset + 1] ^= b'Q' ^ b'A';
    for (blob, device) in [(damaged, MAC_A), (original, [0x22; 16])] {
        assert_eq!(
            VaultSessionResumeMaterial::open_for_device(&blob, &device).unwrap_err(),
            VaultError::SessionExpired
        );
        store.save(&blob).unwrap();
        let mut c = restart(&dir, &store);
        c.set_session_device_binding(Some(device));
        assert!(c.start_async_vault_restore().is_none());
        assert!(store.load().unwrap().is_none());
        let vm = c
            .build_window_view_model(WindowId(1), 1280.0, 800.0)
            .unwrap();
        assert!(!vm.vault.is_unlocked);
        assert_eq!(vm.active_overlay, "none");
    }
}

#[test]
fn restore_rejects_bit_flipped_legacy_and_cose_keys() {
    let legacy = SymmetricKey::aes256_cbc_hmac([1; 32], [2; 32]);
    let cose = SymmetricKey::xaes256_gcm([3; 16], [4; 32]);
    let private = encrypt_type2(b"private", &[1; 16], &legacy).unwrap();
    let wrapped = encrypt_cose_type7_bytes(b"private", false, &[2; 24], &cose).unwrap();
    for (key, segment, mut profile) in [
        (&legacy, [2; 32], serde_json::json!({"privateKey": private})),
        (
            &cose,
            [4; 32],
            serde_json::json!({
                "accountKeys": {"publicKeyEncryptionKeyPair": {"wrappedPrivateKey": wrapped}}
            }),
        ),
        (
            &cose,
            [4; 32],
            serde_json::json!({"accountKeys": {"encryptedPrivateKey": wrapped}}),
        ),
    ] {
        profile["email"] = "alice@example.com".into();
        let (dir, store) = saved_session(
            key,
            RefreshSync::Payload(serde_json::json!({"profile":profile}).to_string()),
            5,
        );
        let original =
            VaultSessionResumeMaterial::open_for_device(&store.load().unwrap().unwrap(), &MAC_A)
                .unwrap();
        let mut record: serde_json::Value =
            serde_json::from_slice(&original.to_bytes().unwrap()).unwrap();
        let mut bytes = B64.decode(record["user_key"].as_str().unwrap()).unwrap();
        let offset = bytes.windows(32).position(|w| w == segment).unwrap();
        bytes[offset] ^= 1;
        // Keep the record internally consistent to exercise private-key verification.
        record["user_key_sha256"] = starstream_browser::updater::hex_digest(
            &<sha2::Sha256 as sha2::Digest>::digest(&bytes),
        )
        .into();
        record["user_key"] = B64.encode(bytes).into();
        let changed =
            VaultSessionResumeMaterial::from_bytes(&serde_json::to_vec(&record).unwrap()).unwrap();
        store
            .save(&changed.seal_for_device(&MAC_A).unwrap())
            .unwrap();
        let mut c = restart(&dir, &store);
        let (id, client, resume) = c.start_async_vault_restore().unwrap();
        let outcome = client.refresh_and_sync(&resume);
        assert!(matches!(outcome.result, Err(VaultError::Crypto(_))));
        c.finish_async_vault_restore(id, outcome);
        assert!(!c.vault().is_unlocked() && store.load().unwrap().is_none());
    }
}

#[test]
fn restore_rejects_changed_profile_key_even_without_items() {
    let (dir, store) = saved_session(
        &SymmetricKey::aes256_cbc_hmac([1; 32], [2; 32]),
        RefreshSync::Payload(r#"{"profile":{"email":"alice@example.com","key":"changed"}}"#.into()),
        5,
    );
    let mut c = restart(&dir, &store);
    let (id, client, resume) = c.start_async_vault_restore().unwrap();
    let outcome = client.refresh_and_sync(&resume);
    assert!(matches!(outcome.result, Err(VaultError::SessionExpired)));
    c.finish_async_vault_restore(id, outcome);
    assert!(!c.vault().is_unlocked() && store.load().unwrap().is_none());
}

#[test]
fn restore_rejects_any_damaged_folder_or_personal_login_field() {
    let key = SymmetricKey::aes256_cbc_hmac([1; 32], [2; 32]);
    let good = serde_json::to_value(build_personal_cipher(&key)).unwrap();
    for field in [
        "/folders/0/name",
        "/ciphers/1/key",
        "/ciphers/1/name",
        "/ciphers/1/login/username",
        "/ciphers/1/login/password",
        "/ciphers/1/login/totp",
        "/ciphers/1/login/uris/0/uri",
    ] {
        let mut payload = serde_json::json!({
            "profile": {"email": "alice@example.com"},
            "folders": [{"id": "f", "name": encrypt_type2(b"folder", &[1; 16], &key).unwrap()}],
            "ciphers": [good, good],
        });
        let damaged = payload.pointer_mut(field).unwrap();
        let mut encrypted = damaged.as_str().unwrap().to_owned();
        let mac = encrypted.rfind('|').unwrap() + 1;
        let replacement = if encrypted.as_bytes()[mac] == b'A' {
            "B"
        } else {
            "A"
        };
        encrypted.replace_range(mac..=mac, replacement);
        *damaged = encrypted.into();
        let (dir, store) = saved_session(&key, RefreshSync::Payload(payload.to_string()), 5);
        let mut c = restart(&dir, &store);
        let (_, client, resume) = c.start_async_vault_restore().unwrap();
        assert!(
            matches!(
                client.refresh_and_sync(&resume).result,
                Err(VaultError::Crypto(_))
            ),
            "{field}"
        );
    }
}

#[test]
fn restore_skips_deleted_non_login_and_inaccessible_organization_ciphers() {
    let key = SymmetricKey::aes256_cbc_hmac([1; 32], [2; 32]);
    let payload = serde_json::json!({
        "profile": {"email": "alice@example.com"},
        "ciphers": [
            {"id":"trash","type":1,"deletedDate":"2026-12-01","name":"broken"},
            {"id":"note","type":2,"name":"broken"},
            {"id":"org","type":1,"organizationId":"unknown","name":"broken"},
            build_personal_cipher(&key)
        ]
    });
    let (dir, store) = saved_session(&key, RefreshSync::Payload(payload.to_string()), 5);
    let mut c = restart(&dir, &store);
    let (id, client, resume) = c.start_async_vault_restore().unwrap();
    c.finish_async_vault_restore(id, client.refresh_and_sync(&resume));
    assert_eq!(c.vault().item_count(), 1);
}

struct CrudServerState {
    email_lower: String,
    expected_hash: String,
    token_key: String,
    ciphers: std::collections::HashMap<String, serde_json::Value>,
    folders: Vec<serde_json::Value>,
    profile: serde_json::Value,
    expected_access_token: String,
    expected_refresh_token: String,
    next_access_token: String,
    next_refresh_token: String,
    force_next_401: bool,
    return_404_on_get_cipher: bool,
    last_put_payload: Option<serde_json::Value>,
    created_seq: usize,
    refresh_count: usize,
}

struct CrudFixtureBundle {
    email: String,
    password: String,
    user_key: SymmetricKey,
    wrapped_cipher_key: String,
    old_personal_pw_enc: String,
    state: Arc<std::sync::Mutex<CrudServerState>>,
}

fn build_crud_initial_ciphers(
    is_v2: bool,
    user_key: &SymmetricKey,
    org_key: &SymmetricKey,
) -> (
    std::collections::HashMap<String, serde_json::Value>,
    String,
    String,
) {
    use starstream_browser::vaultwarden::encrypt_cipher_utf8;

    let per_cipher_key = if is_v2 {
        SymmetricKey::aes256_gcm([0x77; 16], [0x88; 32])
    } else {
        SymmetricKey::aes256_cbc_hmac([0x77; 32], [0x88; 32])
    };
    let wrapped_cipher_key = if is_v2 {
        encrypt_cose_type7_bytes(
            &per_cipher_key.to_cose_bytes().unwrap(),
            true,
            &[0x03; 24],
            user_key,
        )
        .unwrap()
    } else {
        encrypt_type2(&per_cipher_key.to_encoded_bytes(), &[0x03; 16], user_key).unwrap()
    };

    let old_personal_pw_enc = encrypt_cipher_utf8("old-pass-1!", &per_cipher_key).unwrap();
    let mut ciphers = std::collections::HashMap::new();
    ciphers.insert(
        "cipher-personal-rich".to_owned(),
        serde_json::json!({
            "id": "cipher-personal-rich",
            "type": 1,
            "folderId": "folder-work",
            "organizationId": null,
            "key": wrapped_cipher_key,
            "name": encrypt_cipher_utf8("Personal Portal", &per_cipher_key).unwrap(),
            "notes": encrypt_cipher_utf8("Keep this secret note intact", &per_cipher_key).unwrap(),
            "favorite": true,
            "reprompt": 1,
            "collectionIds": ["col-1"],
            "fields": [{"name": "field-enc", "value": "val-enc", "type": 0}],
            "passwordHistory": [{"lastUsedDate": "2026-01-01T00:00:00.000Z", "password": "prev-enc"}],
            "login": {
                "username": encrypt_cipher_utf8("alice@personal.example", &per_cipher_key).unwrap(),
                "password": old_personal_pw_enc,
                "totp": null,
                "fido2Credentials": [{"credentialId": "cred-keep"}],
                "uris": [{"uri": encrypt_cipher_utf8("https://portal.example.com/login", &per_cipher_key).unwrap(), "match": 1}]
            }
        }),
    );
    ciphers.insert(
        "cipher-org-1".to_owned(),
        serde_json::json!({
            "id": "cipher-org-1",
            "type": 1,
            "folderId": null,
            "organizationId": "org-crud",
            "key": null,
            "name": encrypt_cipher_utf8("Org Admin", org_key).unwrap(),
            "favorite": false,
            "reprompt": 0,
            "collectionIds": ["col-org"],
            "login": {
                "username": encrypt_cipher_utf8("admin@org.example", org_key).unwrap(),
                "password": encrypt_cipher_utf8("org-old-pw!", org_key).unwrap(),
                "totp": null,
                "uris": [{"uri": encrypt_cipher_utf8("https://admin.example.com/", org_key).unwrap(), "match": null}]
            }
        }),
    );
    (ciphers, wrapped_cipher_key, old_personal_pw_enc)
}

fn build_crud_fixture(is_v2: bool) -> CrudFixtureBundle {
    use starstream_browser::vaultwarden::encrypt_cose_type7_utf8;

    let email = if is_v2 {
        "crud-v2@example.com"
    } else {
        "crud-v1@example.com"
    };
    let password = "crud-master-password";
    let kdf = KdfConfig::Pbkdf2Sha256 { iterations: 2_000 };
    let master_key = derive_master_key(password, email, kdf).unwrap();
    let pw_hash = (*derive_master_password_hash(&master_key, password)).clone();
    let stretched = stretch_master_key(&master_key);

    let user_key = if is_v2 {
        SymmetricKey::xaes256_gcm([0xab; 16], [0xcd; 32])
    } else {
        SymmetricKey::aes256_cbc_hmac([0x21; 32], [0x42; 32])
    };
    let enc_user_key =
        encrypt_type2(&user_key.to_encoded_bytes(), &[0x01; 16], &stretched).unwrap();

    let mut rng = rand::rng();
    let rsa_priv = PrivateKey::new(&mut rng, 2048).unwrap();
    let rsa_pub = rsa_priv.to_public_key();
    let rsa_der = rsa_priv.to_pkcs8_der().unwrap();
    let enc_priv_key = if is_v2 {
        encrypt_cose_type7_bytes(rsa_der.as_bytes(), false, &[0x02; 24], &user_key).unwrap()
    } else {
        encrypt_type2(rsa_der.as_bytes(), &[0x02; 16], &user_key).unwrap()
    };

    let org_key = if is_v2 {
        SymmetricKey::xaes256_gcm([0x33; 16], [0x44; 32])
    } else {
        SymmetricKey::aes256_cbc_hmac([0x55; 32], [0x66; 32])
    };
    let enc_org_bytes = rsa_pub
        .encrypt(&mut rng, Oaep::<Sha1>::new(), &org_key.to_encoded_bytes())
        .unwrap();
    let enc_org_key = format!("4.{}", B64.encode(enc_org_bytes));

    let (initial_ciphers, wrapped_cipher_key, old_personal_pw_enc) =
        build_crud_initial_ciphers(is_v2, &user_key, &org_key);

    let folder_work_name = if is_v2 {
        encrypt_cose_type7_utf8("Work", &[0x04; 24], &user_key).unwrap()
    } else {
        encrypt_type2(b"Work", &[0x04; 16], &user_key).unwrap()
    };
    let state = Arc::new(std::sync::Mutex::new(CrudServerState {
        email_lower: email.to_owned(),
        expected_hash: pw_hash,
        token_key: enc_user_key.clone(),
        ciphers: initial_ciphers,
        folders: vec![serde_json::json!({"id": "folder-work", "name": folder_work_name})],
        profile: serde_json::json!({
            "id": "user-crud",
            "email": email,
            "key": enc_user_key,
            "privateKey": enc_priv_key,
            "organizations": [{"id": "org-crud", "key": enc_org_key}],
            "kdf": 0,
            "kdfIterations": 2000
        }),
        expected_access_token: "tok-1".into(),
        expected_refresh_token: "ref-1".into(),
        next_access_token: "tok-2".into(),
        next_refresh_token: "ref-2".into(),
        force_next_401: false,
        return_404_on_get_cipher: false,
        last_put_payload: None,
        created_seq: 0,
        refresh_count: 0,
    }));

    CrudFixtureBundle {
        email: email.to_owned(),
        password: password.to_owned(),
        user_key,
        wrapped_cipher_key,
        old_personal_pw_enc,
        state,
    }
}

fn handle_crud_token_request(st: &mut CrudServerState, body_str: &str) -> (&'static str, String) {
    let form: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(body_str.as_bytes())
            .into_owned()
            .collect();
    if form.get("grant_type").map(String::as_str) == Some("refresh_token")
        && form.get("refresh_token").map(String::as_str) == Some(st.expected_refresh_token.as_str())
    {
        st.refresh_count += 1;
        st.expected_access_token = st.next_access_token.clone();
        st.expected_refresh_token = st.next_refresh_token.clone();
        return (
            "200 OK",
            serde_json::json!({
                "access_token": st.expected_access_token,
                "refresh_token": st.expected_refresh_token,
                "token_type": "Bearer",
                "expires_in": 3600
            })
            .to_string(),
        );
    }
    if form.get("username").map(String::as_str) == Some(st.email_lower.as_str())
        && form.get("password").map(String::as_str) == Some(st.expected_hash.as_str())
    {
        return (
            "200 OK",
            serde_json::json!({
                "access_token": st.expected_access_token,
                "refresh_token": st.expected_refresh_token,
                "token_type": "Bearer",
                "expires_in": 3600,
                "Key": st.token_key,
                "Kdf": 0,
                "KdfIterations": 2000
            })
            .to_string(),
        );
    }
    ("400 Bad Request", r#"{"error":"invalid_grant"}"#.to_owned())
}

fn handle_crud_http_request(
    st: &mut CrudServerState,
    method: &str,
    path: &str,
    auth_header: &str,
    body_str: &str,
) -> (&'static str, String) {
    if method == "POST" && path == "/identity/accounts/prelogin" {
        return ("200 OK", r#"{"kdf":0,"kdfIterations":2000}"#.to_owned());
    }
    if method == "POST" && path == "/identity/connect/token" {
        return handle_crud_token_request(st, body_str);
    }
    let expected_auth = format!("Bearer {}", st.expected_access_token);
    if st.force_next_401 || auth_header != expected_auth {
        st.force_next_401 = false;
        return ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_owned());
    }
    if method == "GET" && path == "/api/sync" {
        let ciphers_list: Vec<serde_json::Value> = st.ciphers.values().cloned().collect();
        return (
            "200 OK",
            serde_json::json!({
                "profile": st.profile,
                "folders": st.folders,
                "ciphers": ciphers_list
            })
            .to_string(),
        );
    }
    if method == "POST" && path == "/api/ciphers" {
        let mut payload: serde_json::Value = serde_json::from_str(body_str).unwrap();
        st.created_seq += 1;
        let id = format!("cipher-created-{}", st.created_seq);
        payload["id"] = serde_json::Value::String(id.clone());
        st.ciphers.insert(id, payload.clone());
        return ("200 OK", payload.to_string());
    }
    if method == "GET" && path.starts_with("/api/ciphers/") {
        let id = path.trim_start_matches("/api/ciphers/");
        if !st.return_404_on_get_cipher
            && let Some(c) = st.ciphers.get(id)
        {
            return ("200 OK", c.to_string());
        }
        return ("404 Not Found", r#"{"error":"not_found"}"#.to_owned());
    }
    if method == "PUT" && path.starts_with("/api/ciphers/") && path.ends_with("/delete") {
        let id = path
            .trim_start_matches("/api/ciphers/")
            .trim_end_matches("/delete");
        st.ciphers.remove(id);
        return ("200 OK", "{}".to_owned());
    }
    if method == "PUT" && path.starts_with("/api/ciphers/") {
        let id = path.trim_start_matches("/api/ciphers/");
        let mut payload: serde_json::Value = serde_json::from_str(body_str).unwrap();
        payload["id"] = serde_json::Value::String(id.to_owned());
        st.last_put_payload = Some(payload.clone());
        st.ciphers.insert(id.to_owned(), payload.clone());
        return ("200 OK", payload.to_string());
    }
    ("404 Not Found", r#"{"error":"not_found"}"#.to_owned())
}

fn spawn_crud_mock_server(bundle: &CrudFixtureBundle) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind crud mock");
    let addr = listener.local_addr().expect("crud mock addr");
    let state_bg = Arc::clone(&bundle.state);

    thread::spawn(move || {
        for _ in 0..32 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                continue;
            }
            let parts: Vec<&str> = req_line.split_whitespace().collect();
            if parts.len() < 2 {
                continue;
            }
            let (method, path) = (parts[0].to_owned(), parts[1].to_owned());
            let mut content_len = 0_usize;
            let mut auth_header = String::new();
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    } else if k.eq_ignore_ascii_case("authorization") {
                        auth_header = v.trim().to_owned();
                    }
                }
            }
            let mut body = vec![0_u8; content_len];
            if content_len > 0 {
                let _ = reader.read_exact(&mut body);
            }
            let body_str = String::from_utf8_lossy(&body);
            let (status, resp_body) = {
                let mut st = state_bg.lock().unwrap();
                handle_crud_http_request(&mut st, &method, &path, &auth_header, &body_str)
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    format!("http://{addr}")
}

fn assert_preserved_fields_on_put(bundle: &CrudFixtureBundle, is_v2: bool) {
    let st = bundle.state.lock().unwrap();
    let put = st.last_put_payload.as_ref().expect("PUT recorded");
    assert_eq!(
        put["key"], bundle.wrapped_cipher_key,
        "v2={is_v2}: per-cipher key field must be preserved untouched"
    );
    assert!(
        put["notes"].as_str().is_some(),
        "v2={is_v2}: unedited notes must be preserved"
    );
    assert_eq!(
        put["favorite"],
        serde_json::json!(true),
        "v2={is_v2}: unedited favorite must be preserved"
    );
    assert_eq!(
        put["reprompt"],
        serde_json::json!(1),
        "v2={is_v2}: unedited reprompt must be preserved"
    );
    assert_eq!(
        put["collectionIds"],
        serde_json::json!(["col-1"]),
        "v2={is_v2}: unedited collectionIds must be preserved"
    );
    assert_eq!(
        put["fields"],
        serde_json::json!([{"name": "field-enc", "value": "val-enc", "type": 0}]),
        "v2={is_v2}: unedited custom fields must be preserved"
    );
    assert_eq!(
        put["login"]["fido2Credentials"],
        serde_json::json!([{"credentialId": "cred-keep"}]),
        "v2={is_v2}: unedited fido2Credentials must be preserved"
    );
    assert_eq!(
        put["login"]["uris"][0]["match"],
        serde_json::json!(1),
        "v2={is_v2}: existing URI match mode preserved"
    );
    let hist = put["passwordHistory"]
        .as_array()
        .expect("passwordHistory array");
    assert_eq!(
        hist.len(),
        2,
        "v2={is_v2}: previous passwordHistory preserved and old password appended"
    );
    assert_eq!(
        hist[1]["password"].as_str(),
        Some(bundle.old_personal_pw_enc.as_str()),
        "v2={is_v2}: appended passwordHistory carries encrypted old password"
    );
    assert!(
        hist[1]["lastUsedDate"]
            .as_str()
            .is_some_and(|s| s.ends_with('Z')),
        "v2={is_v2}: passwordHistory lastUsedDate is RFC3339 UTC"
    );
}

fn verify_crud_refresh_delete_resync_and_lock(
    vault: &mut VaultwardenVault,
    client: &VaultwardenClient,
    bundle: &CrudFixtureBundle,
    created_cipher_id: &str,
    mut resume: VaultSessionResumeMaterial,
    is_v2: bool,
) {
    use starstream_browser::vaultwarden::{LoginCipherInput, encrypt_cipher_utf8};

    {
        let mut st = bundle.state.lock().unwrap();
        st.return_404_on_get_cipher = true;
        st.force_next_401 = true;
    }
    let org_edit = vault.update_login_cipher(
        client,
        "cipher-org-1",
        &LoginCipherInput {
            name: "Org Admin Renamed".into(),
            folder_id: None,
            username: Some(SecretString::new("admin@org.example")),
            password: Some(SecretString::new("org-new-pw-777!")),
            totp: None,
            uris: vec!["https://admin.example.com/".into()],
        },
        Some(&resume),
    );
    assert_eq!(
        org_edit.result.expect("org edit succeeded").name,
        "Org Admin Renamed",
        "v2={is_v2}: org item renamed via org_key"
    );
    assert!(
        org_edit.updated_access_token.is_some(),
        "v2={is_v2}: 401 refresh returned new access_token"
    );
    resume = org_edit
        .updated_resume
        .expect("v2={is_v2}: 401 refresh returned rotated resume");
    assert_eq!(
        bundle.state.lock().unwrap().refresh_count,
        1,
        "v2={is_v2}: exactly 1 refresh_token request executed"
    );

    let del = vault.delete_cipher_to_trash(client, created_cipher_id, Some(&resume));
    assert!(del.result.is_ok(), "v2={is_v2}: trash delete succeeded");
    assert_eq!(vault.item_count(), 2, "v2={is_v2}: deleted item removed");

    {
        let mut st = bundle.state.lock().unwrap();
        let extra_folder = encrypt_cipher_utf8("Finance", &bundle.user_key).unwrap();
        st.folders
            .push(serde_json::json!({"id": "folder-finance", "name": extra_folder}));
    }
    assert_eq!(
        vault.resync(client, Some(&resume)).result.unwrap(),
        2,
        "v2={is_v2}: manual resync succeeded"
    );
    assert_eq!(
        vault.folders().len(),
        2,
        "v2={is_v2}: resync refreshed folders"
    );

    vault.lock();
    assert!(!vault.is_unlocked(), "v2={is_v2}: vault locked");
    assert!(
        vault.folders().is_empty() && vault.items().is_empty(),
        "v2={is_v2}: folders and items cleared after lock"
    );
    assert!(
        vault.raw_cipher_clone("cipher-personal-rich").is_none(),
        "v2={is_v2}: raw_ciphers cleared after lock"
    );
    assert_eq!(
        vault.session_context(None).unwrap_err(),
        VaultError::Locked,
        "v2={is_v2}: session_context rejected after lock"
    );
}

fn verify_crud_lifecycle_for_account(is_v2: bool) {
    use starstream_browser::vaultwarden::LoginCipherInput;

    let bundle = build_crud_fixture(is_v2);
    let base_url = spawn_crud_mock_server(&bundle);
    let client = VaultwardenClient::new(&base_url).unwrap();
    let mut vault = VaultwardenVault::new();
    let count = vault
        .unlock(
            &client,
            &bundle.email,
            Zeroizing::new(bundle.password.clone()),
            None,
        )
        .unwrap();
    assert_eq!(count, 2, "v2={is_v2}: expected 2 initial items");
    assert_eq!(
        vault.folders().len(),
        1,
        "v2={is_v2}: decrypted folder list populated"
    );
    let resume = vault.take_resume_material().unwrap();

    let created_item = vault
        .create_login_cipher(
            &client,
            &LoginCipherInput {
                name: "New Signup".into(),
                folder_id: Some("folder-work".into()),
                username: Some(SecretString::new("newuser@example.com")),
                password: Some(SecretString::new("Gen-Pass-9876!")),
                totp: Some(SecretString::new("JBSWY3DPEHPK3PXP")),
                uris: vec!["https://signup.example.org/register".into()],
            },
            Some(&resume),
        )
        .result
        .expect("create login succeeded");
    assert_eq!(vault.item_count(), 3, "v2={is_v2}: created item reflected");
    let matches = vault
        .candidates_for_url("https://signup.example.org/login", Some("Work"))
        .unwrap();
    assert_eq!(
        matches.len(),
        1,
        "v2={is_v2}: created login matches page URL immediately"
    );

    let updated_item = vault
        .update_login_cipher(
            &client,
            "cipher-personal-rich",
            &LoginCipherInput {
                name: "Personal Portal Updated".into(),
                folder_id: Some("folder-work".into()),
                username: Some(SecretString::new("alice+v2@personal.example")),
                password: Some(SecretString::new("New-Rotated-Pass-2!")),
                totp: None,
                uris: vec!["https://portal.example.com/login".into()],
            },
            Some(&resume),
        )
        .result
        .expect("edit personal cipher succeeded");
    assert_eq!(
        updated_item.name, "Personal Portal Updated",
        "v2={is_v2}: updated name reflected"
    );
    assert_preserved_fields_on_put(&bundle, is_v2);
    verify_crud_refresh_delete_resync_and_lock(
        &mut vault,
        &client,
        &bundle,
        &created_item.cipher_id,
        resume,
        is_v2,
    );
}

#[test]
fn crud_resync_401_refresh_and_lock_zeroize_across_v1_and_v2_accounts() {
    verify_crud_lifecycle_for_account(false);
    verify_crud_lifecycle_for_account(true);
}
