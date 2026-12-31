#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use x0x_api::api::ENDPOINTS;
use x0x_client::{
    encode_path_segment, retry_safe, ApiPath, BoxFuture, Client, Error, HistoryQuery, Instance,
    Method, Query, RawEventStream, RequestOptions, Response, X0xApi,
};

#[derive(Debug)]
struct CapturedRequest {
    request_line: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn read_http_request(stream: &mut tokio::net::TcpStream) -> CapturedRequest {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        let n = stream.read(&mut tmp).await.expect("read request");
        assert!(n > 0, "unexpected EOF reading request headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = std::str::from_utf8(&buf[..header_end]).expect("utf8 headers");
    let mut lines = head.split("\r\n");
    let request_line = lines.next().expect("request line").to_string();
    let mut headers = Vec::new();
    let mut content_length = 0usize;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                content_length = val.parse().expect("content-length");
            }
            headers.push((key, val));
        }
    }
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.expect("read request body");
        assert!(n > 0, "unexpected EOF reading request body");
        buf.extend_from_slice(&tmp[..n]);
    }
    let body = buf[header_end..header_end + content_length].to_vec();
    CapturedRequest {
        request_line,
        headers,
        body,
    }
}

async fn spawn_one_shot_server(
    status_line: &'static str,
    content_type: &'static str,
    body: &'static [u8],
) -> (
    String,
    tokio::sync::oneshot::Receiver<CapturedRequest>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let captured = read_http_request(&mut stream).await;
        let _ = tx.send(captured);
        let resp = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(resp.as_bytes()).await.expect("write head");
        stream.write_all(body).await.expect("write body");
        let _ = stream.shutdown().await;
    });
    (format!("http://{addr}"), rx, handle)
}

#[test]
fn debug_redacts_tokens_on_client_and_instance() {
    let instance = Instance::Url {
        base: "http://127.0.0.1:12700",
        token: Some("super-secret-durable-token"),
    };
    let inst_dbg = format!("{instance:?}");
    assert!(inst_dbg.contains("127.0.0.1:12700"), "{inst_dbg}");
    assert!(inst_dbg.contains("<hidden>"), "{inst_dbg}");
    assert!(
        !inst_dbg.contains("super-secret-durable-token"),
        "{inst_dbg}"
    );

    let client = Client::for_instance(instance).expect("client");
    let client_dbg = format!("{client:?}");
    assert!(client_dbg.contains("127.0.0.1:12700"), "{client_dbg}");
    assert!(client_dbg.contains("<hidden>"), "{client_dbg}");
    assert!(
        !client_dbg.contains("super-secret-durable-token"),
        "{client_dbg}"
    );
}

#[test]
fn for_instance_in_never_falls_back_to_default_port_and_validates_inputs() {
    let dir = tempfile::tempdir().expect("tempdir");

    let err = Client::for_instance_in(Instance::Default, dir.path()).unwrap_err();
    assert!(err.is_not_running(), "unexpected error: {err:?}");
    assert!(matches!(
        err,
        Error::NotRunning {
            instance: None,
            base_url: None,
            ..
        }
    ));

    let err_named = Client::for_instance_in(Instance::Named("alice"), dir.path()).unwrap_err();
    assert!(
        err_named.is_not_running(),
        "unexpected error: {err_named:?}"
    );
    match err_named {
        Error::NotRunning {
            instance,
            base_url,
            message,
        } => {
            assert_eq!(instance.as_deref(), Some("alice"));
            assert!(base_url.is_none());
            assert!(message.contains("alice"), "{message}");
        }
        other => panic!("expected NotRunning, got {other:?}"),
    }

    // Empty api.port also fails closed instead of falling back to 127.0.0.1:12700.
    std::fs::create_dir_all(dir.path().join("x0x")).expect("mkdir");
    std::fs::write(dir.path().join("x0x/api.port"), "   \n").expect("write empty port");
    let err_empty = Client::for_instance_in(Instance::Default, dir.path()).unwrap_err();
    assert!(
        err_empty.is_not_running(),
        "unexpected error: {err_empty:?}"
    );

    for bad_name in ["", ".", "..", "a/b", "a\\b"] {
        let err_bad = Client::for_instance_in(Instance::Named(bad_name), dir.path()).unwrap_err();
        assert!(
            matches!(err_bad, Error::InvalidInput(_)),
            "expected InvalidInput for {bad_name:?}, got {err_bad:?}"
        );
    }

    for bad_url in [
        "",
        "   ",
        "ftp://127.0.0.1:12700",
        "http://127.0.0.1:12700/extra",
    ] {
        let err_bad = Client::for_instance_in(
            Instance::Url {
                base: bad_url,
                token: None,
            },
            dir.path(),
        )
        .unwrap_err();
        assert!(
            matches!(err_bad, Error::InvalidInput(_)),
            "expected InvalidInput for {bad_url:?}, got {err_bad:?}"
        );
    }
}

#[tokio::test]
async fn url_instance_with_token_none_never_reads_local_api_token_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("x0x")).expect("mkdir");
    std::fs::write(dir.path().join("x0x/api-token"), "local-secret-token\n").expect("write token");

    let (base, rx, handle) =
        spawn_one_shot_server("200 OK", "application/json", br#"{"ok":true}"#).await;

    let client = Client::for_instance_in(
        Instance::Url {
            base: &base,
            token: None,
        },
        dir.path(),
    )
    .expect("client");

    let health = client.health().await.expect("health");
    assert_eq!(health["ok"], true);

    let captured = rx.await.expect("captured");
    assert!(
        !captured.headers.iter().any(|(k, _)| k == "authorization"),
        "Url with token: None must not send Authorization header: {:?}",
        captured.headers
    );
    handle.await.expect("server");
}

#[tokio::test]
async fn default_and_named_instances_read_port_and_token_from_data_dir() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(unix)]
    let dir = tempfile::Builder::new()
        .prefix("x0x")
        .tempdir_in("/tmp")
        .unwrap_or_else(|_| tempfile::tempdir().expect("tempdir"));
    #[cfg(not(unix))]
    let dir = tempfile::tempdir().expect("tempdir");
    // TCP trap listener on api.port: Named instance must NOT touch it.
    let trap = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("trap");
    let trap_addr = trap.local_addr().expect("addr");
    let base = format!("http://{trap_addr}");
    let trap_hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trap_hit_bg = std::sync::Arc::clone(&trap_hit);
    let trap_task = tokio::spawn(async move {
        if trap.accept().await.is_ok() {
            trap_hit_bg.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let alice_dir = dir.path().join("x0x-alice");
    std::fs::create_dir_all(&alice_dir).expect("mkdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&alice_dir, std::fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");
    }
    std::fs::write(alice_dir.join("api.port"), format!("{trap_addr}\n")).expect("write port");
    std::fs::write(alice_dir.join("api-token"), "alice-file-token\n").expect("write token");

    let (tx, rx) = tokio::sync::oneshot::channel();
    #[cfg(unix)]
    let handle = {
        use std::os::unix::fs::PermissionsExt;
        let sock_path = alice_dir.join("api.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind api.sock");
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.expect("read");
            let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
            let headers: Vec<(String, String)> = raw
                .split("\r\n")
                .skip(1)
                .take_while(|l| !l.is_empty())
                .filter_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
                })
                .collect();
            let _ = tx.send(headers);
            let body = br#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.expect("write head");
            stream.write_all(body).await.expect("write body");
            let _ = stream.shutdown().await;
        })
    };

    #[cfg(windows)]
    let handle = {
        let Ok(x0x_client::LocalEndpoint::Pipe(pipe_name)) =
            x0x_api::local_endpoint::local_api_endpoint(&alice_dir)
        else {
            panic!("expected Windows pipe endpoint");
        };
        let mut server = x0x_api::local_endpoint::with_api_pipe_security_attributes(|sa| unsafe {
            tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(&pipe_name, sa)
        })
        .expect("create pipe");
        tokio::spawn(async move {
            server.connect().await.expect("accept pipe");
            let mut buf = vec![0u8; 4096];
            let n = server.read(&mut buf).await.expect("read");
            let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
            let headers: Vec<(String, String)> = raw
                .split("\r\n")
                .skip(1)
                .take_while(|l| !l.is_empty())
                .filter_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
                })
                .collect();
            let _ = tx.send(headers);
            let body = br#"{"ok":true}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            server.write_all(resp.as_bytes()).await.expect("write head");
            server.write_all(body).await.expect("write body");
            let _ = server.flush().await;
        })
    };

    let client = Client::for_instance_in(Instance::Named("alice"), dir.path()).expect("client");
    assert_eq!(client.base_url(), base);
    let resp = client
        .get(&ApiPath::new("/status"))
        .await
        .expect("get status");
    assert_eq!(resp.status, 200);

    let headers = rx.await.expect("captured");
    let auth = headers
        .iter()
        .find(|(k, _)| k == "authorization")
        .map(|(_, v)| v.as_str());
    // When ambient X0X_API_TOKEN is unset in the test process, the file token is used.
    if std::env::var("X0X_API_TOKEN")
        .ok()
        .is_none_or(|t| t.is_empty())
    {
        assert_eq!(auth, Some("Bearer alice-file-token"));
    } else {
        assert!(auth.is_some());
    }
    assert!(
        !trap_hit.load(std::sync::atomic::Ordering::SeqCst),
        "Instance::Named must use the local socket/pipe, not TCP"
    );
    trap_task.abort();
    handle.await.expect("server");
}

#[test]
fn encode_path_segment_and_api_path_behave_safely() {
    assert_eq!(encode_path_segment("abc-123_4.5~Z"), "abc-123_4.5~Z");
    assert_eq!(
        encode_path_segment("a/b?c#d%e f:g"),
        "a%2Fb%3Fc%23d%25e%20f%3Ag"
    );

    let p = ApiPath::new("/groups")
        .segment("a/b?c#d")
        .segment("members")
        .segment("id:1");
    assert_eq!(p.as_str(), "/groups/a%2Fb%3Fc%23d/members/id%3A1");
    assert!(p.validate().is_ok());

    let trailing = ApiPath::new("/groups/").segment("abc");
    assert_eq!(trailing.as_str(), "/groups/abc");
    assert!(trailing.validate().is_ok());

    for invalid in [
        ApiPath::new("no-leading-slash"),
        ApiPath::new("/a?b=1"),
        ApiPath::new("/a#frag"),
        ApiPath::new("/a\nb"),
        ApiPath::new("/groups").segment(""),
        ApiPath::new("/groups").segment("."),
        ApiPath::new("/groups").segment(".."),
        ApiPath::new("/groups/%2e%2e"),
    ] {
        assert!(
            matches!(invalid.validate(), Err(Error::InvalidInput(_))),
            "expected InvalidInput for {}",
            invalid.as_str()
        );
    }
}

#[tokio::test]
async fn query_verbatim_validation_and_wire_preservation() {
    let client = Client::for_instance(Instance::Url {
        base: "http://127.0.0.1:1",
        token: None,
    })
    .expect("client");

    for bad in [
        "a=1\rb=2", "a=1\nb=2", "a=1 b=2", "a=1\tb=2", "a=1#frag", "a=1\0",
    ] {
        let err = client
            .get_query(&ApiPath::new("/history"), Query::Verbatim(bad))
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::InvalidInput(_)),
            "expected InvalidInput for {bad:?}, got {err:?}"
        );
    }

    let (base, rx, handle) =
        spawn_one_shot_server("200 OK", "application/json", br#"{"ok":true}"#).await;
    let client = Client::for_instance(Instance::Url {
        base: &base,
        token: None,
    })
    .expect("client");

    let resp = client
        .get_query(
            &ApiPath::new("/history"),
            Query::Verbatim("scope=dm%3Aabc&tag=a%2Bb"),
        )
        .await
        .expect("get_query");
    assert_eq!(resp.status, 200);

    let captured = rx.await.expect("captured");
    assert_eq!(
        captured.request_line,
        "GET /history?scope=dm%3Aabc&tag=a%2Bb HTTP/1.1"
    );
    handle.await.expect("server");
}

#[test]
fn response_helpers_and_error_classification() {
    let ok = Response {
        status: 200,
        body: Bytes::from_static(br#"{"value":42}"#),
    };
    assert!(ok.is_success());
    assert_eq!(ok.text().unwrap(), r#"{"value":42}"#);
    assert_eq!(ok.value().unwrap()["value"], 42);
    let parsed: Value = ok.json().unwrap();
    assert_eq!(parsed["value"], 42);
    assert!(ok.into_success().is_ok());

    let r401 = Response {
        status: 401,
        body: Bytes::from_static(br#"{"error":"bad token","reason":"token_expired"}"#),
    };
    let e401 = r401.into_success().unwrap_err();
    assert!(e401.is_unauthorized());
    assert!(!e401.is_forbidden());
    assert!(!e401.is_server_error());
    assert_eq!(e401.status(), Some(401));
    assert_eq!(e401.error_message(), Some("bad token"));
    assert_eq!(e401.reason(), Some("token_expired"));
    assert!(e401.body_bytes().is_some());

    let r403 = Response {
        status: 403,
        body: Bytes::from_static(br#"{"error":"denied","reason":"scope_denied"}"#),
    };
    let e403 = r403.into_success().unwrap_err();
    assert!(e403.is_forbidden());
    assert!(!e403.is_unauthorized());
    assert!(!e403.is_server_error());
    assert_eq!(e403.status(), Some(403));
    assert_eq!(e403.error_message(), Some("denied"));
    assert_eq!(e403.reason(), Some("scope_denied"));

    let r503 = Response {
        status: 503,
        body: Bytes::from_static(br#"{"error":"history disabled"}"#),
    };
    let e503 = r503.into_success().unwrap_err();
    assert!(e503.is_server_error());
    assert_eq!(e503.status(), Some(503));
    assert_eq!(e503.error_message(), Some("history disabled"));
    assert_eq!(e503.reason(), None);

    let bad_utf8 = Response {
        status: 200,
        body: Bytes::from_static(&[0xff, 0xfe]),
    };
    assert!(matches!(bad_utf8.text(), Err(Error::Decode(_))));
    assert!(matches!(bad_utf8.value(), Err(Error::Decode(_))));
}

#[tokio::test]
async fn request_returns_ok_for_non_2xx_and_verbs_send_expected_methods() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let base = format!("http://{addr}");

    let server = tokio::spawn(async move {
        let responses: &[(&str, &str)] = &[
            (
                "404 Not Found",
                r#"{"error":"missing","reason":"not_found"}"#,
            ),
            ("200 OK", r#"{"created":true}"#),
            ("200 OK", r#"{"updated":true}"#),
            ("200 OK", r#"{"patched":true}"#),
            ("200 OK", r#"{"deleted":true}"#),
        ];
        let mut captured = Vec::new();
        for (status, body) in responses {
            let (mut stream, _) = listener.accept().await.expect("accept");
            captured.push(read_http_request(&mut stream).await);
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.expect("write");
            let _ = stream.shutdown().await;
        }
        captured
    });

    let client = Client::for_instance(Instance::Url {
        base: &base,
        token: Some("tok"),
    })
    .expect("client");

    // Raw request returns Ok(Response) on 404.
    let raw_404 = client
        .request(
            Method::Get,
            &ApiPath::new("/groups").segment("g1").segment("join-status"),
            Query::None,
            None,
            RequestOptions::default(),
        )
        .await
        .expect("request returns Ok on 404");
    assert_eq!(raw_404.status, 404);
    assert_eq!(raw_404.reason().as_deref(), Some("not_found"));

    let p_post = ApiPath::new("/publish");
    let post_resp = client
        .post(&p_post, Some(&json!({"topic":"t","payload":"p"})))
        .await
        .expect("post");
    assert_eq!(post_resp.value().unwrap()["created"], true);

    let put_resp = client
        .put(&ApiPath::new("/profile"), &json!({"display_name":"Ada"}))
        .await
        .expect("put");
    assert_eq!(put_resp.value().unwrap()["updated"], true);

    let patch_resp = client
        .patch(
            &ApiPath::new("/contacts").segment("a1"),
            &json!({"trust_level":"trusted"}),
        )
        .await
        .expect("patch");
    assert_eq!(patch_resp.value().unwrap()["patched"], true);

    let del_resp = client
        .delete(&ApiPath::new("/contacts").segment("a1"))
        .await
        .expect("delete");
    assert_eq!(del_resp.value().unwrap()["deleted"], true);

    let captured = server.await.expect("server");
    assert_eq!(
        captured[0].request_line,
        "GET /groups/g1/join-status HTTP/1.1"
    );
    assert_eq!(captured[1].request_line, "POST /publish HTTP/1.1");
    assert_eq!(captured[2].request_line, "PUT /profile HTTP/1.1");
    assert_eq!(captured[3].request_line, "PATCH /contacts/a1 HTTP/1.1");
    assert_eq!(captured[4].request_line, "DELETE /contacts/a1 HTTP/1.1");
}

#[tokio::test]
async fn history_and_auth_session_lifecycle() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let base = format!("http://{addr}");

    let server = tokio::spawn(async move {
        // 1. GET /history
        let (mut s1, _) = listener.accept().await.expect("accept 1");
        let r1 = read_http_request(&mut s1).await;
        let b1 = br#"{"ok":true,"count":1,"next_before_id":9,"records":[{"id":10,"text":"hi"}]}"#;
        s1.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b1.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        s1.write_all(b1).await.unwrap();

        // 2. POST /auth/session
        let (mut s2, _) = listener.accept().await.expect("accept 2");
        let r2 = read_http_request(&mut s2).await;
        let b2 = br#"{"session_token":"sess-1","expires_in":900,"idle_timeout_secs":1800}"#;
        s2.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b2.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        s2.write_all(b2).await.unwrap();

        // 3. POST /auth/session/refresh
        let (mut s3, _) = listener.accept().await.expect("accept 3");
        let r3 = read_http_request(&mut s3).await;
        let b3 = br#"{"session_token":"sess-2","expires_in":900,"idle_timeout_secs":1800}"#;
        s3.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b3.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        s3.write_all(b3).await.unwrap();

        // 4. POST /auth/session/revoke
        let (mut s4, _) = listener.accept().await.expect("accept 4");
        let r4 = read_http_request(&mut s4).await;
        let b4 = br#"{"revoked":true}"#;
        s4.write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                b4.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        s4.write_all(b4).await.unwrap();

        (r1, r2, r3, r4)
    });

    let client = Client::for_instance(Instance::Url {
        base: &base,
        token: Some("durable-tok"),
    })
    .expect("client");

    let empty_hq = HistoryQuery::new("   ");
    assert!(matches!(
        client.history(&empty_hq).await,
        Err(Error::InvalidInput(_))
    ));

    let hq = HistoryQuery::new("group:g1")
        .limit(10)
        .before_id(20)
        .since_ms(100)
        .until_ms(200);
    let page = client.history(&hq).await.expect("history");
    assert_eq!(page.count, 1);
    assert_eq!(page.next_before_id, Some(9));
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.raw.status, 200);

    let pass = client.auth_session().await.expect("auth_session");
    assert_eq!(pass.expose(), "sess-1");
    assert_eq!(pass.expires_in, 900);
    assert_eq!(pass.idle_timeout_secs, 1800);
    assert_eq!(pass.gui_url(), format!("{base}/gui?token=sess-1"));
    let dbg = format!("{pass:?}");
    assert!(dbg.contains("<hidden>"), "{dbg}");
    assert!(!dbg.contains("sess-1"), "{dbg}");

    let pass2 = client
        .auth_session_refresh(&pass, Some(1500))
        .await
        .expect("refresh");
    assert_eq!(pass2.expose(), "sess-2");

    let revoked = client.auth_session_revoke(&pass2).await.expect("revoke");
    assert!(revoked);

    let (r1, r2, r3, r4) = server.await.expect("server");
    assert!(r1.request_line.starts_with(
        "GET /history?scope=group%3Ag1&limit=10&before_id=20&since_ms=100&until_ms=200 "
    ));
    assert_eq!(r2.request_line, "POST /auth/session HTTP/1.1");
    assert!(r2
        .headers
        .iter()
        .any(|(k, v)| k == "authorization" && v == "Bearer durable-tok"));
    assert_eq!(r3.request_line, "POST /auth/session/refresh HTTP/1.1");
    assert!(r3
        .headers
        .iter()
        .any(|(k, v)| k == "authorization" && v == "Bearer sess-1"));
    assert_eq!(
        serde_json::from_slice::<Value>(&r3.body).unwrap(),
        json!({"idle_ms": 1500})
    );
    assert_eq!(r4.request_line, "POST /auth/session/revoke HTTP/1.1");
    assert!(r4
        .headers
        .iter()
        .any(|(k, v)| k == "authorization" && v == "Bearer sess-2"));
}

#[tokio::test]
async fn not_running_and_timeout_errors_on_live_loopback_sockets() {
    // Bind and drop to obtain an unused ephemeral loopback port -> connection refused.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_addr = listener.local_addr().expect("addr");
    drop(listener);

    let dead_client = Client::for_instance(Instance::Url {
        base: &format!("http://{dead_addr}"),
        token: None,
    })
    .expect("client");
    let err = dead_client.health().await.unwrap_err();
    assert!(err.is_not_running(), "expected NotRunning, got {err:?}");

    // Stalled server -> RequestOptions timeout triggers Error::Timeout.
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let stall_addr = stall_listener.local_addr().expect("addr");
    let stall_task = tokio::spawn(async move {
        let (mut stream, _) = stall_listener.accept().await.expect("accept");
        let _ = read_http_request(&mut stream).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
    });

    let stall_client = Client::for_instance(Instance::Url {
        base: &format!("http://{stall_addr}"),
        token: None,
    })
    .expect("client");
    let timeout_err = stall_client
        .request(
            Method::Get,
            &ApiPath::new("/health"),
            Query::None,
            None,
            RequestOptions::with_timeout(Duration::from_millis(50)),
        )
        .await
        .unwrap_err();
    assert!(
        timeout_err.is_timeout(),
        "expected Timeout, got {timeout_err:?}"
    );
    stall_task.abort();
}

#[tokio::test]
async fn events_stream_rejects_non_2xx_and_bounds_only_connect_plus_headers() {
    // 1. 401 -> Error::Unauthorized
    let (base401, rx401, h401) = spawn_one_shot_server(
        "401 Unauthorized",
        "application/json",
        br#"{"error":"bad token"}"#,
    )
    .await;
    let c401 = Client::for_instance(Instance::Url {
        base: &base401,
        token: None,
    })
    .expect("client");
    let err401 = c401
        .events(Query::None, RequestOptions::default())
        .await
        .unwrap_err();
    assert!(err401.is_unauthorized(), "got {err401:?}");
    let _ = rx401.await;
    h401.await.expect("h401");

    // 2. 403 -> Error::Http { status: 403 } (is_forbidden)
    let (base403, rx403, h403) = spawn_one_shot_server(
        "403 Forbidden",
        "application/json",
        br#"{"error":"forbidden","reason":"policy_denied"}"#,
    )
    .await;
    let c403 = Client::for_instance(Instance::Url {
        base: &base403,
        token: None,
    })
    .expect("client");
    let err403 = c403
        .events(Query::None, RequestOptions::default())
        .await
        .unwrap_err();
    assert!(err403.is_forbidden(), "got {err403:?}");
    assert_eq!(err403.reason(), Some("policy_denied"));
    let _ = rx403.await;
    h403.await.expect("h403");

    // 3. Delayed headers > timeout -> Error::Timeout
    let slow_head_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let slow_head_addr = slow_head_listener.local_addr().expect("addr");
    let slow_head_task = tokio::spawn(async move {
        let (mut stream, _) = slow_head_listener.accept().await.expect("accept");
        let _ = read_http_request(&mut stream).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    });
    let c_slow = Client::for_instance(Instance::Url {
        base: &format!("http://{slow_head_addr}"),
        token: None,
    })
    .expect("client");
    let err_to = c_slow
        .events(
            Query::None,
            RequestOptions::with_timeout(Duration::from_millis(50)),
        )
        .await
        .unwrap_err();
    assert!(err_to.is_timeout(), "got {err_to:?}");
    slow_head_task.abort();

    // 4. Headers arrive immediately, body chunk arrives AFTER options.timeout -> stream still receives chunk!
    let sse_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let sse_addr = sse_listener.local_addr().expect("addr");
    let sse_task = tokio::spawn(async move {
        let (mut stream, _) = sse_listener.accept().await.expect("accept");
        let req = read_http_request(&mut stream).await;
        assert_eq!(req.request_line, "GET /events?since=1 HTTP/1.1");
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        stream.flush().await.unwrap();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        stream
            .write_all(b"event: message\ndata: {\"ok\":true}\n\n")
            .await
            .unwrap();
        let _ = stream.shutdown().await;
    });

    let c_sse = Client::for_instance(Instance::Url {
        base: &format!("http://{sse_addr}"),
        token: None,
    })
    .expect("client");
    let mut stream = c_sse
        .events(
            Query::Pairs(&[("since", "1")]),
            RequestOptions::with_timeout(Duration::from_secs(1)),
        )
        .await
        .expect("events stream opens");
    assert_eq!(stream.status(), 200);
    let chunk = stream
        .next_chunk()
        .await
        .expect("chunk ok")
        .expect("chunk present");
    assert!(
        std::str::from_utf8(&chunk)
            .unwrap()
            .contains("event: message"),
        "{:?}",
        chunk
    );
    assert!(stream.next_chunk().await.unwrap().is_none());
    sse_task.await.expect("sse");

    // In-memory RawEventStream rejects non-2xx statuses too.
    assert!(matches!(
        RawEventStream::from_chunks(401, std::iter::empty()),
        Err(Error::InvalidInput(_))
    ));
}

#[test]
fn retry_safe_matches_endpoint_registry_and_fails_closed_for_unknown() {
    for ep in ENDPOINTS {
        assert_eq!(
            retry_safe(ep.method, ep.path),
            ep.retry_safe,
            "mismatch for {} {}",
            ep.method,
            ep.path
        );
    }
    assert!(retry_safe(Method::Get, "/health"));
    assert!(retry_safe(Method::Get, "/routes"));
    assert!(retry_safe(Method::Get, "/groups/abc123/members?limit=10"));
    assert!(retry_safe(Method::Delete, "/contacts/001122"));
    assert!(retry_safe(Method::Put, "/stores/s1/k1"));
    assert!(retry_safe(Method::Patch, "/groups/g1/policy"));
    assert!(retry_safe(Method::Post, "/agent/sign"));
    assert!(retry_safe(Method::Post, "/rider/inbox/ack"));
    assert!(!retry_safe(Method::Post, "/direct/send"));
    assert!(!retry_safe(Method::Post, "/rider/refresh"));
    assert!(!retry_safe(Method::Post, "/auth/session"));
    assert!(!retry_safe(Method::Post, "/auth/session/refresh"));
    assert!(!retry_safe(Method::Patch, "/task-lists/l1/tasks/t1"));
    assert!(!retry_safe(Method::Post, "/contacts/prune"));
    assert!(retry_safe(Method::Get, "/stores/s1/keys"));
    assert!(retry_safe(Method::Get, "/stores/s1/mykey"));
    assert!(retry_safe(Method::Put, "/stores/s1/keys"));
    assert!(retry_safe(Method::Get, "/groups/discover"));
    assert!(retry_safe(Method::Get, "/groups/g1"));
    assert!(retry_safe(Method::Get, "/rider/node"));
    assert!(retry_safe(Method::Get, "/rider/groups"));
    assert!(!retry_safe(Method::Post, "/exec/run"));
    assert!(retry_safe(Method::Get, "/exec/run/req-1"));
    assert!(retry_safe(Method::Get, "/files/requests"));
    assert!(!retry_safe(Method::Post, "/files/requests/t1/accept"));
    assert!(retry_safe(Method::Delete, "/files/requests/t1"));
    assert!(retry_safe(Method::Delete, "/files/transfers/t1"));
    assert!(retry_safe(
        Method::Delete,
        "/files/transfers/t1?delete_file=true"
    ));
    assert!(!retry_safe(Method::Get, "/health/"));
    assert!(!retry_safe(Method::Get, "/nonexistent/endpoint"));
}

#[tokio::test]
async fn x0x_api_trait_is_dyn_compatible_and_arc_delegates() {
    let (base, rx, handle) =
        spawn_one_shot_server("200 OK", "application/json", br#"{"status":"ok"}"#).await;
    let client = Client::for_instance(Instance::Url {
        base: &base,
        token: None,
    })
    .expect("client");
    let api: Arc<dyn X0xApi> = Arc::new(client);
    let path = ApiPath::new("/health");
    let fut: BoxFuture<'_, Result<Response, Error>> = api.request(
        Method::Get,
        &path,
        Query::None,
        None,
        RequestOptions::default(),
    );
    let resp = fut.await.expect("dyn call");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.value().unwrap()["status"], "ok");
    let _ = rx.await;
    handle.await.expect("handle");
}

#[cfg(feature = "mock")]
#[tokio::test]
async fn mock_client_queues_replies_records_calls_and_errors_when_unanswered() {
    use x0x_client::{MockClient, MockQuery};

    let mock = Arc::new(MockClient::new());
    mock.push_json(200, &json!({"ok": true, "n": 1}));
    mock.push_event_chunks([Ok(Bytes::from_static(b"data: hello\n\n"))]);

    let api: Arc<dyn X0xApi> = mock.clone();
    let path = ApiPath::new("/groups").segment("g1");
    let resp = api
        .request(
            Method::Post,
            &path,
            Query::Pairs(&[("a", "1")]),
            Some(&json!({"msg": "hi"})),
            RequestOptions::with_timeout(Duration::from_secs(3)),
        )
        .await
        .expect("mock reply");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.value().unwrap()["n"], 1);
    assert_eq!(mock.remaining_replies(), 0);

    // Unanswered call errors clearly.
    let unanswered = api
        .request(
            Method::Get,
            &ApiPath::new("/health"),
            Query::None,
            None,
            RequestOptions::default(),
        )
        .await
        .unwrap_err();
    assert!(matches!(unanswered, Error::Transport(_)));

    let mut es = api
        .events(Query::Verbatim("after=5"), RequestOptions::default())
        .await
        .expect("mock events");
    assert_eq!(es.status(), 200);
    assert_eq!(
        es.next_chunk().await.unwrap().as_deref(),
        Some(b"data: hello\n\n".as_slice())
    );
    assert!(es.next_chunk().await.unwrap().is_none());

    // Unanswered events call errors.
    assert!(matches!(
        api.events(Query::None, RequestOptions::default()).await,
        Err(Error::Transport(_))
    ));

    let calls = mock.take_calls();
    assert_eq!(calls.len(), 4);
    assert_eq!(calls[0].method, Method::Post);
    assert_eq!(calls[0].path, "/groups/g1");
    assert_eq!(
        calls[0].query,
        MockQuery::Pairs(vec![("a".into(), "1".into())])
    );
    assert_eq!(calls[0].body, Some(json!({"msg": "hi"})));
    assert_eq!(calls[0].timeout, Some(Duration::from_secs(3)));
    assert_eq!(calls[1].path, "/health");
    assert_eq!(calls[2].path, "/events");
    assert_eq!(calls[2].query, MockQuery::Verbatim("after=5".into()));
    assert_eq!(calls[3].path, "/events");
    assert!(mock.calls().is_empty());
}

#[cfg(any(feature = "cli", feature = "rider"))]
#[tokio::test]
async fn client_subscribe_events_returns_typed_reconnecting_event_stream() {
    use x0x_client::{DaemonEvent, EventStreamOptions, Resync, StreamItem};

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        // First connection sends one event then closes.
        let (mut s1, _) = listener.accept().await.expect("accept 1");
        let req1 = read_http_request(&mut s1).await;
        assert_eq!(req1.request_line, "GET /events HTTP/1.1");
        assert!(req1
            .headers
            .iter()
            .any(|(k, v)| k == "authorization" && v == "Bearer typed-tok"));
        s1.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n\
              event: kv:changed\ndata: {\"type\":\"kv:changed\",\"data\":{\"store_id\":\"s1\",\"origins\":[\"local\"]}}\n\n",
        )
        .await
        .unwrap();
        let _ = s1.shutdown().await;

        // Second connection stays open after reconnect.
        let (mut s2, _) = listener.accept().await.expect("accept 2");
        let _ = read_http_request(&mut s2).await;
        s2.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });

    let client = Client::for_instance(Instance::Url {
        base: &format!("http://{addr}"),
        token: Some("typed-tok"),
    })
    .expect("client");

    let mut stream = client
        .subscribe_events(EventStreamOptions::default())
        .await
        .expect("subscribe_events");

    let first = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("first item in time")
        .expect("stream open")
        .expect("no error");
    assert!(matches!(
        first,
        StreamItem::Event {
            event: DaemonEvent::KvChanged(ref kv),
            ..
        } if kv.store_id.as_deref() == Some("s1")
    ));

    let second = tokio::time::timeout(Duration::from_secs(5), stream.next())
        .await
        .expect("reconnect in time")
        .expect("stream open")
        .expect("no error");
    assert_eq!(second, StreamItem::Resync(Resync::Reconnected));

    server.abort();
}
