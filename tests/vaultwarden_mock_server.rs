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
    SyncOrganization, SyncPayload, SyncProfile, SyncUri, VaultError, VaultwardenClient,
    VaultwardenVault, derive_master_key, derive_master_password_hash, encrypt_type2,
    stretch_master_key,
};
use zeroize::Zeroizing;

struct MockAccountFixture {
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
        "access_token": "mock-bearer-token-secret",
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
    }
}

fn spawn_mock_vaultwarden_server(fixture: Arc<MockAccountFixture>, max_requests: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");

    thread::spawn(move || {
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
                    let params: std::collections::HashMap<String, String> =
                        url::form_urlencoded::parse(body_str.as_bytes())
                            .into_owned()
                            .collect();
                    let grant_ok = params.get("grant_type").map(String::as_str) == Some("password");
                    let user_ok =
                        params.get("username").map(String::as_str) == Some(fixture.email.as_str());
                    let pw_ok = params.get("password").map(String::as_str)
                        == Some(fixture.expected_password_hash.as_str());
                    if grant_ok && user_ok && pw_ok {
                        ("200 OK", fixture.token_json.clone())
                    } else {
                        (
                            "400 Bad Request",
                            r#"{"error":"invalid_grant","error_description":"invalid_username_or_password"}"#.into(),
                        )
                    }
                }
                ("GET", "/api/sync") => {
                    if auth_header == "Bearer mock-bearer-token-secret" {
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
        let base_url = spawn_mock_vaultwarden_server(Arc::clone(&fixture), 5);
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

        verify_unlocked_vault_behavior(&mut vault);
    }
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
