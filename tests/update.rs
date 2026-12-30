use starstream_browser::updater::*;
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::TcpListener,
};

#[test]
fn check_and_stage_on_loopback() {
    let socket = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!(
        "http://{}/miyabisun/starstream-browser",
        socket.local_addr().expect("addr")
    );
    let server = std::thread::spawn(move || {
        let digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let atom = r#"<entry><id>repo/v9.9.0</id><content type="html">&lt;p&gt;Fixed&lt;/p&gt;</content></entry>"#;
        for index in 0..10 {
            let (mut stream, _) = socket.accept().expect("accept");
            let mut reader = BufReader::new(&stream);
            let mut req = String::new();
            while reader.read_line(&mut req).expect("request") > 2 {}
            let path = match index {
                1 | 8 => ".atom".into(),
                2 | 4 | 9 => format!("/download/v9.9.0/{BIN_ASSET}.sha256"),
                3 | 5 => format!("/download/v9.9.0/{BIN_ASSET}"),
                _ => "/latest".into(),
            };
            assert!(
                req.contains("Chrome/")
                    && req.starts_with(&format!(
                        "GET /miyabisun/starstream-browser/releases{path} HTTP/"
                    )),
                "unexpected request {req}"
            );
            let (status, body) = match index {
                0 | 7 => (
                    "302 Found\r\nLocation: /miyabisun/starstream-browser/releases/tag/v9.9.0",
                    String::new(),
                ),
                1 => ("200 OK", atom.into()),
                2 => ("200 OK", format!("{}  {BIN_ASSET}\n", "0".repeat(64))),
                4 => ("200 OK", format!("{digest}  {BIN_ASSET}\n")),
                6 => ("404 Not Found", String::new()),
                8 | 9 => (
                    "307 Temporary Redirect\r\nLocation: https://api.github.com/forbidden",
                    String::new(),
                ),
                _ => ("200 OK", "abc".into()),
            };
            write!(
                stream,
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .expect("respond");
        }
    });
    let client = Updater::new(&base).expect("client");
    let release = client
        .check_for_updates("0.1.1")
        .expect("check")
        .expect("release");
    assert!(
        release.available && release.notes.text == "Fixed",
        "parsed release"
    );
    let dir = tempfile::tempdir().expect("dir");
    let bin = dir.path().join("old");
    fs::write(&bin, "old").expect("old");
    assert!(
        matches!(
            client.stage(&bin, &release.tag),
            Err(UpdaterError::ChecksumMismatch)
        ),
        "reject corruption"
    );
    assert_eq!(
        fs::read_dir(dir.path()).expect("files").count(),
        1,
        "cleaned"
    );
    let staged = client.stage(&bin, &release.tag).expect("stage");
    assert_eq!(fs::read(staged.path()).expect("asset"), b"abc", "verified");
    assert_eq!(fs::read(&bin).expect("original"), b"old", "still running");
    assert!(
        client.check_for_updates("1.0.0").expect("404").is_none(),
        "no release"
    );
    assert_eq!(
        client.check_for_updates("0.1.1"),
        Err(UpdaterError::ForbiddenApiHost),
        "reject Atom redirect"
    );
    assert!(
        matches!(
            client.stage(&bin, &release.tag),
            Err(UpdaterError::ForbiddenApiHost)
        ),
        "reject checksum redirect"
    );
    server.join().expect("server");
}

#[cfg(not(target_os = "macos"))]
#[test]
fn app_bundle_stages_core_dylib_without_modifying_app() {
    use sha2::{Digest, Sha256};
    use starstream_browser::runtime_loader;

    let socket = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!(
        "http://{}/miyabisun/starstream-browser",
        socket.local_addr().expect("addr")
    );
    let payload = b"fake-core-dylib-payload";
    let digest = hex_digest(&Sha256::digest(payload));
    let digest_for_server = digest.clone();
    let server = std::thread::spawn(move || {
        for index in 0..4 {
            let (mut stream, _) = socket.accept().expect("accept");
            let mut reader = BufReader::new(&stream);
            let mut req = String::new();
            while reader.read_line(&mut req).expect("request") > 2 {}
            let path = match index {
                0 | 2 => format!("/download/v9.9.0/{CORE_ASSET}.sha256"),
                _ => format!("/download/v9.9.0/{CORE_ASSET}"),
            };
            assert!(
                req.starts_with(&format!(
                    "GET /miyabisun/starstream-browser/releases{path} HTTP/"
                )),
                "unexpected app bundle update request: {req}"
            );
            let body: Vec<u8> = match index {
                0 => format!("{}  {CORE_ASSET}\n", "0".repeat(64)).into_bytes(),
                2 => format!("{digest_for_server}  {CORE_ASSET}\n").into_bytes(),
                _ => payload.to_vec(),
            };
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .expect("header");
            stream.write_all(&body).expect("body");
        }
    });

    let dir = tempfile::tempdir().expect("dir");
    let app = dir.path().join("Starstream.app");
    let launcher = app.join("Contents/MacOS/starstream-browser");
    fs::create_dir_all(app.join("Contents/MacOS")).expect("app dirs");
    fs::write(&launcher, b"immutable-launcher").expect("launcher");
    let runtime_dir = dir.path().join("runtime");

    let client = Updater::new(&base).expect("client");
    assert!(
        matches!(
            client.stage_with_runtime_dir(&launcher, "v9.9.0", &runtime_dir),
            Err(UpdaterError::ChecksumMismatch)
        ),
        "reject corrupted core dylib"
    );
    assert!(
        !runtime_dir.join(runtime_loader::MANIFEST_FILENAME).exists(),
        "no active manifest after failed checksum"
    );

    let staged = client
        .stage_with_runtime_dir(&launcher, "v9.9.0", &runtime_dir)
        .expect("stage core dylib");
    assert_eq!(
        fs::read(&launcher).expect("launcher bytes"),
        b"immutable-launcher",
        "Starstream.app launcher untouched"
    );
    assert_eq!(
        fs::read(staged.path()).expect("staged dylib bytes"),
        payload,
        "core dylib placed under versions/9.9.0"
    );
    let staged_manifest = staged.staged_manifest_path().expect("staged manifest path");
    let manifest = runtime_loader::RuntimeManifest::parse(
        &fs::read_to_string(staged_manifest).expect("read staged manifest"),
    )
    .expect("valid staged manifest");
    assert_eq!(manifest.version, "9.9.0", "manifest version");
    assert_eq!(manifest.sha256, digest, "manifest sha256");

    // Activating staged manifest makes runtime_loader select the new core over older bundled core.
    fs::rename(
        staged_manifest,
        runtime_dir.join(runtime_loader::MANIFEST_FILENAME),
    )
    .expect("activate manifest");
    let bundled = app.join("Contents/Frameworks/libstarstream_core.dylib");
    let candidates = runtime_loader::select_core_candidates(&runtime_dir, "0.1.16", &bundled);
    assert_eq!(candidates.len(), 2, "external core selected first");
    assert!(candidates[0].is_external, "first candidate is external");
    assert_eq!(candidates[0].path, staged.path(), "points to staged dylib");

    server.join().expect("server");
}
