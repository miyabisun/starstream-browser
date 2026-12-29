use starstream_browser::{
    controller::{AppController, StatusTone, WebViewStateUpdate},
    storage::load_state,
    theme::SystemAppearance,
    url_clean::default_url_clean_rules,
    url_share::{ShareSource, build_payload, normalize_endpoint_url, post_share},
    workspace::WindowId,
};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};

struct RecordedPost {
    target: String,
    content_type: String,
    body: serde_json::Value,
}

fn read_post_request(listener: &TcpListener) -> (TcpStream, RecordedPost) {
    let (stream, _) = listener.accept().unwrap();
    let mut reader = BufReader::new(&stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let parts: Vec<&str> = line.split_whitespace().collect();
    assert_eq!(parts.first().copied(), Some("POST"), "expected HTTP POST");
    let target = parts[1].to_owned();

    let mut content_length = 0usize;
    let mut content_type = String::new();
    loop {
        line.clear();
        reader.read_line(&mut line).unwrap();
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().unwrap();
            } else if k.eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_owned();
            }
        }
    }
    let mut raw_body = vec![0u8; content_length];
    reader.read_exact(&mut raw_body).unwrap();
    let body: serde_json::Value = serde_json::from_slice(&raw_body).unwrap();
    (
        stream,
        RecordedPost {
            target,
            content_type,
            body,
        },
    )
}

fn write_http_response(mut stream: TcpStream, status: u16, extra_headers: &str, body: &str) {
    write!(
        stream,
        "HTTP/1.1 {status} Status\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
}

fn wait_for_notice(ctrl: &mut AppController, win: WindowId) -> (StatusTone, String) {
    for _ in 0..400 {
        let effects = ctrl.finish_url_shares();
        if !effects.is_empty() {
            let notice = ctrl
                .build_window_view_model(win, 800., 560.)
                .unwrap()
                .status_notice
                .expect("expected share completion notice");
            return (notice.tone, notice.message);
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for share completion");
}

#[test]
fn post_share_preserves_explicit_path_and_query_and_enforces_status_and_no_redirect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let endpoint = format!("http://{addr}/api/inbox?source=browser&mode=strict");

    let server = thread::spawn(move || {
        let (s1, req1) = read_post_request(&listener);
        write_http_response(s1, 201, "", r#"{"ok":true}"#);

        let (s2, req2) = read_post_request(&listener);
        write_http_response(s2, 500, "", r#"{"error":"internal"}"#);

        let (s3, req3) = read_post_request(&listener);
        write_http_response(s3, 302, "Location: /redirected\r\n", r#"{"redirect":true}"#);

        (req1, req2, req3)
    });

    let rules = default_url_clean_rules();
    let payload = build_payload(
        "https://example.com/post/123?utm_source=feed&id=7",
        &rules,
        ShareSource::Page,
        Some("Example Article"),
        Some("Important sentence"),
        Some("First line\n\nSecond   line"),
    )
    .unwrap();

    assert!(
        post_share(&endpoint, &payload).is_ok(),
        "HTTP 201 must succeed"
    );
    let err_500 = post_share(&endpoint, &payload).unwrap_err();
    assert!(
        err_500.contains("HTTP 500"),
        "HTTP 500 must report status code: {err_500}"
    );
    let err_302 = post_share(&endpoint, &payload).unwrap_err();
    assert!(
        err_302.contains("HTTP 302"),
        "302 redirect must not be followed and must fail: {err_302}"
    );

    let (req1, req2, req3) = server.join().unwrap();
    for req in [&req1, &req2, &req3] {
        assert_eq!(
            req.target, "/api/inbox?source=browser&mode=strict",
            "POST request must keep full path and query verbatim"
        );
        assert!(
            req.content_type
                .to_ascii_lowercase()
                .starts_with("application/json"),
            "POST must send application/json content type: {}",
            req.content_type
        );
    }
    assert_eq!(
        req1.body,
        serde_json::json!({
            "url": "https://example.com/post/123?id=7",
            "source": "page",
            "title": "Example Article",
            "selection": "Important sentence",
            "excerpt": "First line Second line"
        }),
        "posted JSON payload must match contract"
    );

    // Server socket is closed now; subsequent POST must fail with connect error.
    let err_conn = post_share(&endpoint, &payload).unwrap_err();
    assert!(
        err_conn.contains("接続できません"),
        "closed port must return connection error: {err_conn}"
    );
}

#[test]
fn controller_endpoint_configuration_and_toolbar_layout_sync() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.json");
    let mut ctrl = AppController::new_in_memory(state_path.clone(), SystemAppearance::Dark);
    ctrl.bootstrap_initial_window();
    let win1 = WindowId(1);
    ctrl.open_new_window(Some(win1));
    let win2 = WindowId(2);

    // Unset by default: share button hidden, address bar 316px at 800x560.
    for win in [win1, win2] {
        let vm = ctrl.build_window_view_model(win, 800., 560.).unwrap();
        assert_eq!(
            vm.address_actions.address_share_rect, None,
            "share rect must be None when endpoint unset"
        );
        assert!(
            !vm.address_actions.can_share_url,
            "can_share_url must be false when endpoint unset"
        );
        assert_eq!(
            vm.address_rect.width, 316.0,
            "minimum-window address bar stays 316px when endpoint unset"
        );
        assert!(
            vm.settings.share_endpoint.is_empty(),
            "settings share_endpoint starts empty"
        );
    }

    // Invalid endpoint must fail without mutating persisted state.
    assert!(
        ctrl.set_share_endpoint("https://user@example.com/api/inbox")
            .is_err(),
        "credentials in endpoint must be rejected"
    );
    assert!(
        !ctrl.has_share_endpoint(),
        "failed save must keep endpoint unset"
    );

    let endpoint = "https://example.com/api/inbox?source=browser";
    let effects = ctrl.set_share_endpoint(endpoint).unwrap();
    assert_eq!(
        effects.len(),
        2,
        "saving endpoint must sync all open windows"
    );
    assert_eq!(
        load_state(&state_path)
            .unwrap()
            .url_share_endpoint
            .as_deref(),
        Some(endpoint),
        "endpoint must persist to state.json"
    );

    for win in [win1, win2] {
        let vm = ctrl.build_window_view_model(win, 800., 560.).unwrap();
        assert!(
            vm.address_actions.address_share_rect.is_some(),
            "share button visible across all windows when endpoint configured"
        );
        assert!(
            !vm.address_actions.can_share_url,
            "share button disabled on about:blank"
        );
        assert_eq!(
            vm.address_rect.width, 282.0,
            "minimum-window address bar shrinks to 282px when share visible"
        );
        assert_eq!(
            vm.settings.share_endpoint, endpoint,
            "settings view model exposes configured endpoint"
        );
    }

    // Clear endpoint -> button hidden again and address bar restored to 316px.
    ctrl.set_share_endpoint("").unwrap();
    let vm_cleared = ctrl.build_window_view_model(win1, 800., 560.).unwrap();
    assert_eq!(
        vm_cleared.address_actions.address_share_rect, None,
        "clearing endpoint hides share button"
    );
    assert_eq!(
        vm_cleared.address_rect.width, 316.0,
        "clearing endpoint restores 316px address bar width"
    );
    assert_eq!(
        normalize_endpoint_url(&vm_cleared.settings.share_endpoint).unwrap(),
        None,
        "cleared share_endpoint is empty"
    );
}

#[test]
fn controller_async_page_and_link_share_delivery_and_toasts() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.json");
    let mut ctrl = AppController::new_in_memory(state_path, SystemAppearance::Dark);
    ctrl.bootstrap_initial_window();
    let win = WindowId(1);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/api/inbox", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let (s1, req1) = read_post_request(&listener);
        write_http_response(s1, 201, "", r#"{"id":1}"#);
        let (s2, req2) = read_post_request(&listener);
        write_http_response(s2, 200, "", r#"{"id":2}"#);
        let (s3, req3) = read_post_request(&listener);
        write_http_response(s3, 500, "", r#"{"error":"boom"}"#);
        (req1, req2, req3)
    });

    ctrl.set_share_endpoint(&endpoint).unwrap();
    let active_tab = ctrl.persisted().registry.workspaces()[0].active_tab_id();
    ctrl.on_webview_state_changed(
        win,
        active_tab,
        WebViewStateUpdate {
            url: Some("https://example.com/article?utm_medium=social&ref=keep"),
            title: Some("Fallback Tab Title"),
            is_loading: false,
            can_go_back: false,
            can_go_forward: false,
        },
    );
    assert!(
        ctrl.build_window_view_model(win, 800., 560.)
            .unwrap()
            .address_actions
            .can_share_url,
        "share button enabled on HTTP/HTTPS page"
    );

    // 1. Page share (with JS fallback title = None -> uses tab title).
    ctrl.share_current_page(win, None, Some("Quoted text"), Some("Body   excerpt\nhere"));
    let (tone1, msg1) = wait_for_notice(&mut ctrl, win);
    assert_eq!(tone1, StatusTone::Success, "201 page share succeeds");
    assert_eq!(
        msg1, "URLを送信しました: https://example.com/article?ref=keep",
        "success toast shows cleaned URL"
    );

    // 2. Link share (cleans YouTube tracking param, excerpt always null).
    ctrl.share_link(
        win,
        "https://youtube.com/watch?v=abc&si=junk&t=12",
        Some("Watch video"),
        Some("Selected context"),
    );
    let (tone2, msg2) = wait_for_notice(&mut ctrl, win);
    assert_eq!(tone2, StatusTone::Success, "200 link share succeeds");
    assert_eq!(
        msg2, "URLを送信しました: https://youtube.com/watch?v=abc&t=12",
        "link share toast shows cleaned link URL"
    );

    // 3. Failed POST (HTTP 500 -> Danger toast).
    ctrl.share_link(win, "https://example.com/fail", Some("Fail link"), None);
    let (tone3, msg3) = wait_for_notice(&mut ctrl, win);
    assert_eq!(
        tone3,
        StatusTone::Danger,
        "500 response triggers Danger toast"
    );
    assert!(
        msg3.contains("HTTP 500"),
        "Danger toast includes HTTP status: {msg3}"
    );

    let (req1, req2, req3) = server.join().unwrap();
    assert_eq!(req1.target, "/api/inbox", "page POST path");
    assert_eq!(
        req1.body,
        serde_json::json!({
            "url": "https://example.com/article?ref=keep",
            "source": "page",
            "title": "Fallback Tab Title",
            "selection": "Quoted text",
            "excerpt": "Body excerpt here"
        }),
        "page share JSON payload"
    );
    assert_eq!(req2.target, "/api/inbox", "link POST path");
    assert_eq!(
        req2.body,
        serde_json::json!({
            "url": "https://youtube.com/watch?v=abc&t=12",
            "source": "link",
            "title": "Watch video",
            "selection": "Selected context",
            "excerpt": null
        }),
        "link share JSON payload"
    );
    assert_eq!(req3.body["source"], "link", "third request source");
}
