use starstream_browser::{
    url_clean::default_url_clean_rules,
    url_clean_sync::{normalize_url, sync},
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    thread,
};
#[test]
fn endpoints() {
    assert_eq!(normalize_url(" ").unwrap(), None);
    assert_eq!(
        normalize_url(" https://sync.example.com/base// ")
            .unwrap()
            .unwrap(),
        "https://sync.example.com/base"
    );
    for bad in [
        "http:foo",
        "file:///tmp",
        "https://a@b",
        "https://a:b@b",
        "https://example.com/?",
        "https://example.com/#",
    ] {
        assert!(normalize_url(bad).is_err(), "{bad}");
    }
}
fn request(l: &TcpListener, method: &str) -> (std::net::TcpStream, serde_json::Value) {
    let (s, _) = l.accept().unwrap();
    let mut r = BufReader::new(&s);
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    assert_eq!(
        line,
        format!("{method} /api/v1/url-clean-rules HTTP/1.1\r\n")
    );
    let mut len = 0;
    loop {
        line.clear();
        r.read_line(&mut line).unwrap();
        if line == "\r\n" {
            break;
        }
        if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
            len = n.trim().parse().unwrap();
        }
    }
    if method == "PUT" {
        let mut bytes = vec![0; len];
        r.read_exact(&mut bytes).unwrap();
        let input: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (s, input)
    } else {
        (s, serde_json::Value::Null)
    }
}
fn respond(mut s: std::net::TcpStream, status: u16, body: &serde_json::Value) {
    write!(s,"HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.to_string().len()).unwrap();
}
fn mock(
    responses: Vec<(&'static str, u16, serde_json::Value)>,
) -> (String, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    (
        url,
        thread::spawn(move || {
            let mut revision = 0;
            for (method, status, body) in responses {
                let (s, input) = request(&l, method);
                if method == "PUT" {
                    assert_eq!(input["base_revision"], revision);
                    if status == 200 {
                        assert_eq!(input["rules"], body["rules"]);
                    }
                }
                if status == 200 {
                    revision = body["revision"].as_u64().unwrap();
                }
                respond(s, status, &body);
            }
        }),
    )
}
#[test]
fn exchange() {
    use serde_json::json;
    let rules = default_url_clean_rules();
    let empty = json!({"revision":0,"updated_at":null,"rules":[]});
    let saved = json!({"revision":1,"updated_at":"now","rules":rules});
    let current = json!({"revision":2,"updated_at":null,"rules":[]});
    let (base, server) = mock(vec![
        ("GET", 200, empty),
        ("PUT", 200, saved),
        ("GET", 200, json!({"revision":1,"rules":[]})),
        (
            "PUT",
            409,
            json!({"error":"revision_conflict","message":"changed","current":current}),
        ),
        ("GET", 400, json!({})),
        ("GET", 413, json!({})),
        ("GET", 500, json!({})),
    ]);
    assert_eq!(sync(&base, None, &rules).unwrap().state.revision, 1);
    assert_eq!(sync(&base, None, &rules).unwrap().state.rules, vec![]);
    let conflict = sync(&base, Some(1), &rules).unwrap();
    assert!(conflict.conflict);
    assert_eq!(conflict.state.revision, 2);
    assert!(sync(&base, None, &rules).unwrap_err().contains("ルール"));
    assert!(sync(&base, None, &rules).unwrap_err().contains("大き"));
    assert!(sync(&base, None, &rules).is_err());
    server.join().unwrap();
    assert!(sync(&base, None, &rules).is_err());
}

use starstream_browser::{
    controller::AppController, storage::load_state, theme::SystemAppearance, workspace::WindowId,
};
fn settle(c: &mut AppController) -> starstream_browser::controller::CleanSettings {
    for _ in 0..500 {
        c.finish_clean_sync();
        let vm = c.build_window_view_model(WindowId(1), 800., 560.).unwrap();
        if vm.settings.clean.sync_status != "同期中…" {
            return vm.settings.clean;
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("sync timed out")
}
#[test]
fn controller_serializes_edits_and_keeps_local_changes_offline() {
    use serde_json::json;
    let rules = default_url_clean_rules();
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("state.json");
    let mut c = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
    c.bootstrap_initial_window();
    let (base, server) = mock(vec![
        ("GET", 200, json!({"revision":0,"rules":[]})),
        ("PUT", 200, json!({"revision":1,"rules":rules})),
        ("PUT", 200, json!({"revision":2,"rules":&rules[1..]})),
        (
            "PUT",
            409,
            json!({"error":"revision_conflict","message":"conflict","current":{"revision":3,"rules":rules}}),
        ),
        ("GET", 200, json!({"revision":4,"rules":&rules[..2]})),
    ]);
    c.clean_action("connect", &base).unwrap();
    assert_eq!(
        c.build_window_view_model(WindowId(1), 800., 560.)
            .unwrap()
            .settings
            .clean
            .sync_status,
        "同期中…"
    );
    c.clean_action("delete", &rules[0].id).unwrap();
    assert_eq!(load_state(&path).unwrap().url_clean_rules, rules[1..]);
    assert!(!settle(&mut c).sync_failed);
    assert_eq!(c.persisted().url_clean_rules, rules[1..]);
    assert_eq!(load_state(&path).unwrap().url_clean_sync_revision, 2);
    c.clean_action("toggle", &rules[1].id).unwrap();
    let failure = settle(&mut c);
    assert!(failure.sync_failed && failure.sync_status.contains("競合"));
    assert_eq!(c.persisted().url_clean_rules, rules);
    let mut c = AppController::load_from_disk(path.clone(), SystemAppearance::Dark);
    c.bootstrap_initial_window();
    assert!(!settle(&mut c).sync_failed);
    assert_eq!(c.persisted().url_clean_rules, rules[..2]);
    server.join().unwrap();
    c.clean_action("delete", &rules[0].id).unwrap();
    assert!(settle(&mut c).sync_failed);
    assert_eq!(load_state(&path).unwrap().url_clean_rules, rules[1..2]);
    assert!(
        c.build_window_view_model(WindowId(1), 800., 560.)
            .unwrap()
            .status_notice
            .is_none()
    );
    c.clean_action("connect", "").unwrap();
    assert_eq!(c.persisted().url_clean_sync_revision, 0);
    assert_eq!(settle(&mut c).sync_status, "ローカル保存のみ");
}

#[test]
fn edit_during_pull_conflicts_with_unapplied_remote_revision() {
    use serde_json::json;
    use std::{sync::mpsc, time::Duration};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.json");
    let mut c = AppController::new_in_memory(path.clone(), SystemAppearance::Dark);
    c.bootstrap_initial_window();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (started, waiting) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let rules = default_url_clean_rules();
    let remote = json!({"revision":2,"rules":&rules[..2]});
    let initial = json!({"revision":1,"rules":rules});
    let server = thread::spawn(move || {
        respond(request(&listener, "GET").0, 200, &initial);
        let (get, _) = request(&listener, "GET");
        started.send(()).unwrap();
        paused.recv_timeout(Duration::from_secs(5)).unwrap();
        respond(get, 200, &remote);
        let (put, input) = request(&listener, "PUT");
        assert_eq!(input["base_revision"], 1);
        respond(
            put,
            409,
            &json!({"error":"revision_conflict","current":remote}),
        );
        input
    });
    c.clean_action("connect", &base).unwrap();
    assert!(!settle(&mut c).sync_failed);
    assert_eq!(c.persisted().url_clean_sync_revision, 1);
    c.clean_action("pull", "").unwrap();
    waiting.recv_timeout(Duration::from_secs(5)).unwrap();
    c.clean_action("delete", &rules[0].id).unwrap();
    resume.send(()).unwrap();
    let result = settle(&mut c);
    assert_eq!(server.join().unwrap()["rules"], json!(&rules[1..]));
    assert!(result.sync_failed && result.sync_status.contains("競合"));
    assert_eq!(c.persisted().url_clean_rules, rules[..2]);
    let saved = load_state(&path).unwrap();
    assert_eq!(saved.url_clean_sync_revision, 2);
    assert_eq!(saved.url_clean_rules, rules[..2]);
}
