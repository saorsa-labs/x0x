//! `EventStream` against a scripted HTTP server: one script per connection.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use x0x_client::{
    DaemonClient, DaemonEvent, EventStream, EventStreamOptions, OutputFormat, Resync, StreamItem,
};

enum Script {
    /// Answer 200 with this SSE text, then close the connection.
    Close(String),
    /// Answer 200 with this SSE text in small pieces, then stay open.
    Hold(String),
    /// Answer with this status and a JSON error.
    Refuse(u16),
}

struct Server {
    addr: std::net::SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
}

async fn serve(scripts: Vec<Script>) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requests);
    tokio::spawn(async move {
        let mut held = Vec::new();
        for script in scripts {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            log.lock()
                .unwrap()
                .push(String::from_utf8(request).unwrap());
            const OK: &str =
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\nconnection: close\r\n\r\n";
            match script {
                Script::Close(body) => {
                    socket
                        .write_all((OK.to_string() + &body).as_bytes())
                        .await
                        .unwrap();
                }
                Script::Hold(body) => {
                    socket.write_all(OK.as_bytes()).await.unwrap();
                    for piece in body.as_bytes().chunks(7) {
                        socket.write_all(piece).await.unwrap();
                        socket.flush().await.unwrap();
                        tokio::task::yield_now().await;
                    }
                    held.push(socket);
                }
                Script::Refuse(status) => {
                    let body = r#"{"ok":false,"error":"no entry"}"#;
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all((head + body).as_bytes()).await.unwrap();
                }
            }
        }
        std::future::pending::<()>().await;
    });
    Server { addr, requests }
}

impl Server {
    fn client(&self) -> DaemonClient {
        DaemonClient::new_in(
            None,
            Some(&self.addr.to_string()),
            Some("secret"),
            std::path::Path::new("/nonexistent"),
            OutputFormat::Json,
        )
        .unwrap()
    }

    fn paths(&self) -> Vec<String> {
        let requests = self.requests.lock().unwrap();
        requests
            .iter()
            .map(|r| r.split(' ').nth(1).unwrap().to_string())
            .collect()
    }
}

async fn next(stream: &mut EventStream) -> StreamItem {
    tokio::time::timeout(Duration::from_secs(10), stream.next())
        .await
        .expect("an item in time")
        .expect("stream is open")
        .expect("no error")
}

fn frame(event: &str, data: serde_json::Value) -> String {
    format!("event: {event}\ndata: {data}\n\n")
}

fn wrapped(event: &str, data: serde_json::Value) -> String {
    frame(event, serde_json::json!({ "type": event, "data": data }))
}

fn direct_message(event: &str, msg_id: &str) -> String {
    frame(
        event,
        serde_json::json!({
            "sender": "aa", "machine_id": "bb", "payload": "aGk=", "content_type": "chat",
            "received_at": 7, "verified": true, "msg_id": msg_id,
        }),
    )
}

#[tokio::test]
async fn events_are_typed_and_unknown_ones_are_kept() {
    let body = [
        ": ping\n\n".to_string(),
        wrapped(
            "kv:changed",
            serde_json::json!({ "store_id": "s1", "origins": ["remote"] }),
        ),
        wrapped(
            "task:changed",
            serde_json::json!({ "list_id": null, "lagged": true }),
        ),
        wrapped(
            "exec.completed",
            serde_json::json!({
                "request_id": "r1", "agent_id": "aa", "state": "completed", "code": 3,
                "signal": null, "duration_ms": 41, "truncated": false,
                "denial_reason": null, "error_kind": null,
            }),
        ),
        wrapped("future.event", serde_json::json!({ "x": 1 })),
        wrapped(
            "owner.synced",
            serde_json::json!({ "not": "the known shape" }),
        ),
        frame(
            "resync",
            serde_json::json!({ "type": "resync", "stream": "exec" }),
        ),
    ]
    .concat();
    let server = serve(vec![Script::Hold(body)]).await;
    let mut stream = server
        .client()
        .subscribe_events(EventStreamOptions::default())
        .await
        .unwrap();

    let StreamItem::Event {
        event: DaemonEvent::KvChanged(kv),
        id: None,
    } = next(&mut stream).await
    else {
        panic!("kv:changed");
    };
    assert_eq!(kv.store_id.as_deref(), Some("s1"));
    let StreamItem::Event {
        event: DaemonEvent::TaskChanged(task),
        ..
    } = next(&mut stream).await
    else {
        panic!("task:changed");
    };
    assert!(task.lagged && task.list_id.is_none());
    let StreamItem::Event {
        event: DaemonEvent::ExecCompleted(exec),
        ..
    } = next(&mut stream).await
    else {
        panic!("exec.completed");
    };
    assert_eq!((exec.request_id.as_str(), exec.code), ("r1", Some(3)));
    for (name, data) in [
        ("future.event", serde_json::json!({ "x": 1 })),
        (
            "owner.synced",
            serde_json::json!({ "not": "the known shape" }),
        ),
    ] {
        assert_eq!(
            next(&mut stream).await,
            StreamItem::Event {
                id: None,
                event: DaemonEvent::Other {
                    event_type: name.to_string(),
                    data
                },
            }
        );
    }
    assert_eq!(
        next(&mut stream).await,
        StreamItem::Resync(Resync::Lagged {
            stream: "exec".to_string()
        })
    );
    let requests = server.requests.lock().unwrap();
    assert!(requests[0].contains("authorization: Bearer secret"));
}

#[tokio::test]
async fn reconnect_reports_resync_first_and_replays_only_missed_messages() {
    let server = serve(vec![
        Script::Close(direct_message("direct_message", "m1")),
        Script::Refuse(503),
        Script::Hold(
            [
                direct_message("history_direct_message", "m1"),
                direct_message("history_direct_message", "m2"),
                frame("live", serde_json::json!({})),
            ]
            .concat(),
        ),
    ])
    .await;
    let mut stream = server
        .client()
        .subscribe_direct_events(EventStreamOptions::default().with_backfill(5))
        .await
        .unwrap();

    let StreamItem::Event {
        event: DaemonEvent::DirectMessage(m1),
        ..
    } = next(&mut stream).await
    else {
        panic!("direct_message");
    };
    assert_eq!((m1.msg_id.as_deref(), m1.replayed), (Some("m1"), false));
    assert_eq!(
        next(&mut stream).await,
        StreamItem::Resync(Resync::Reconnected)
    );
    let StreamItem::Event {
        event: DaemonEvent::DirectMessage(m2),
        ..
    } = next(&mut stream).await
    else {
        panic!("history_direct_message");
    };
    assert_eq!((m2.msg_id.as_deref(), m2.replayed), (Some("m2"), true));
    assert_eq!(
        next(&mut stream).await,
        StreamItem::Event {
            id: None,
            event: DaemonEvent::Live
        }
    );
    assert_eq!(server.paths(), vec!["/direct/events?backfill=5"; 3]);
}

#[tokio::test]
async fn a_refused_stream_ends_with_one_error() {
    let server = serve(vec![Script::Refuse(401)]).await;
    let refused = server
        .client()
        .subscribe_events(EventStreamOptions::default())
        .await;
    assert!(refused.unwrap_err().to_string().contains("no entry"));

    let server = serve(vec![Script::Close(String::new()), Script::Refuse(401)]).await;
    let mut stream = server
        .client()
        .subscribe_events(EventStreamOptions::default())
        .await
        .unwrap();
    assert!(stream.next().await.unwrap().is_err());
    assert!(stream.next().await.is_none());
}

#[tokio::test]
async fn a_cancelled_next_loses_nothing() {
    let server = serve(vec![
        Script::Close(String::new()),
        Script::Hold(wrapped(
            "kv:changed",
            serde_json::json!({ "store_id": "s1" }),
        )),
    ])
    .await;
    let mut stream = server
        .client()
        .subscribe_events(EventStreamOptions::default())
        .await
        .unwrap();
    let mut items = Vec::new();
    while items.len() < 2 {
        if let Ok(item) = tokio::time::timeout(Duration::from_millis(1), stream.next()).await {
            items.push(item.unwrap().unwrap());
        }
    }
    assert_eq!(items[0], StreamItem::Resync(Resync::Reconnected));
    assert!(matches!(
        items[1],
        StreamItem::Event {
            event: DaemonEvent::KvChanged(_),
            ..
        }
    ));
}

#[tokio::test]
async fn reconnect_follows_a_restarted_daemon_to_its_new_port() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(unix)]
    let data = tempfile::Builder::new()
        .prefix("x0x")
        .tempdir_in("/tmp")
        .unwrap_or_else(|_| tempfile::tempdir().unwrap());
    #[cfg(not(unix))]
    let data = tempfile::tempdir().unwrap();
    let instance = data.path().join("x0x");
    std::fs::create_dir(&instance).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&instance, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(instance.join("api.port"), "127.0.0.1:18001").unwrap();

    #[cfg(unix)]
    let (closed_rx, srv1, sock_path) = {
        use std::os::unix::fs::PermissionsExt;
        let sock_path = instance.join("api.sock");
        let listener1 = tokio::net::UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let srv1 = tokio::spawn(async move {
            let (mut stream, _) = listener1.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = stream.shutdown().await;
            drop(listener1);
            let _ = closed_tx.send(());
        });
        (closed_rx, srv1, sock_path)
    };

    #[cfg(windows)]
    let (closed_rx, srv1, pipe_name) = {
        let Ok(x0x_client::LocalEndpoint::Pipe(pipe_name)) =
            x0x_api::local_endpoint::local_api_endpoint(&instance)
        else {
            panic!("expected Windows pipe endpoint");
        };
        let mut server1 = x0x_api::local_endpoint::with_api_pipe_security_attributes(|sa| unsafe {
            tokio::net::windows::named_pipe::ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(&pipe_name, sa)
        })
        .unwrap();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let srv1 = tokio::spawn(async move {
            server1.connect().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = server1.read(&mut buf).await;
            let _ = server1
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n",
                )
                .await;
            let _ = server1.flush().await;
            drop(server1);
            let _ = closed_tx.send(());
        });
        (closed_rx, srv1, pipe_name)
    };

    let client =
        DaemonClient::new_in(None, None, Some("secret"), data.path(), OutputFormat::Json).unwrap();
    let mut stream = client
        .subscribe_events(EventStreamOptions::default())
        .await
        .unwrap();
    closed_rx.await.unwrap();
    let _ = srv1.await;

    // Second daemon instance: replaces socket/pipe and updates api.port (Host header).
    std::fs::write(instance.join("api.port"), "127.0.0.1:18002").unwrap();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<String>();

    #[cfg(unix)]
    let srv2 = {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::remove_file(&sock_path);
        let listener2 = tokio::net::UnixListener::bind(&sock_path).unwrap();
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener2.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            let _ = seen_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
                .await;
            std::future::pending::<()>().await;
        })
    };

    #[cfg(windows)]
    let srv2 = tokio::spawn(async move {
        // Recreating with `first_pipe_instance(true)` returns ERROR_ACCESS_DENIED (5)
        // until the client stream observes EOF and drops its old NamedPipeClient handle.
        const ERROR_ACCESS_DENIED: i32 = 5;
        let mut server2 = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match x0x_api::local_endpoint::with_api_pipe_security_attributes(|sa| unsafe {
                    tokio::net::windows::named_pipe::ServerOptions::new()
                        .first_pipe_instance(true)
                        .reject_remote_clients(true)
                        .create_with_security_attributes_raw(&pipe_name, sa)
                }) {
                    Ok(server) => return server,
                    Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED) => {
                        tokio::task::yield_now().await;
                    }
                    Err(err) => panic!("recreate pipe {pipe_name}: {err}"),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("timed out recreating pipe {pipe_name}"));
        server2.connect().await.unwrap();
        let mut buf = [0u8; 4096];
        let n = server2.read(&mut buf).await.unwrap_or(0);
        let _ = seen_tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
        let _ = server2
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n")
            .await;
        let _ = server2.flush().await;
        std::future::pending::<()>().await;
    });

    assert_eq!(
        next(&mut stream).await,
        StreamItem::Resync(Resync::Reconnected)
    );
    let req2 = seen_rx.await.unwrap();
    assert!(req2.starts_with("GET /events HTTP/1.1\r\n"), "{req2}");
    assert!(
        req2.to_ascii_lowercase().contains("host: 127.0.0.1:18002"),
        "Host header must reflect updated api.port: {req2}"
    );
    srv2.abort();
}

#[tokio::test]
async fn rider_stream_resumes_from_the_cursor_of_the_last_frame() {
    let inbox = |cursor: &str, row: u64| {
        format!(
            "id: {cursor}\n{}",
            frame("inbox", serde_json::json!({ "id": row }))
        )
    };
    let task = format!(
        "id: r1:9:7\n{}",
        frame("task:changed", serde_json::json!({ "list_id": "l1" }))
    );
    let resync = format!(
        "id: r1:9:8\n{}",
        frame(
            "resync",
            serde_json::json!({ "type": "resync", "stream": "tasks" })
        )
    );
    let server = serve(vec![
        Script::Close([inbox("r1:9:5", 9), inbox("r1:9:6", 4), task, resync].concat()),
        Script::Hold(inbox("r1:10:9", 10)),
    ])
    .await;
    let data = tempfile::tempdir().unwrap();
    let state = x0x_client::HarnessLocalState {
        label: "h".to_string(),
        sub_agent_id: "aa".to_string(),
        daemon_agent_id: "bb".to_string(),
        group_id: "g".to_string(),
        token_id: 1,
        family_id: 1,
        refresh_seq: 0,
        expires_at_unix: u64::MAX,
        max_refresh_until: None,
        groups: Vec::new(),
        scopes: Vec::new(),
        stores: Vec::new(),
        bin: "claude".to_string(),
        bin_path: None,
        cwd: None,
    };
    x0x_client::save_local_state(data.path(), &state).unwrap();
    x0x_client::save_rider_token(data.path(), "h", "rider").unwrap();
    let base = format!("http://{}", server.addr);
    let client = x0x_client::RiderClient::open_in(data.path().to_path_buf(), base, "h").unwrap();

    let mut stream = client.subscribe_events(Some("r1:3:4")).await.unwrap();
    for (cursor, row_id) in [("r1:9:5", 9), ("r1:9:6", 4)] {
        let StreamItem::Event {
            id,
            event: DaemonEvent::Inbox(row),
        } = next(&mut stream).await
        else {
            panic!("inbox row");
        };
        assert_eq!(id.as_deref(), Some(cursor));
        assert_eq!(row["id"], row_id);
    }
    assert!(matches!(
        next(&mut stream).await,
        StreamItem::Event { id: Some(id), event: DaemonEvent::TaskChanged(_) } if id == "r1:9:7"
    ));
    assert_eq!(
        next(&mut stream).await,
        StreamItem::Resync(Resync::Lagged {
            stream: "tasks".to_string()
        })
    );
    assert_eq!(
        next(&mut stream).await,
        StreamItem::Resync(Resync::Reconnected)
    );
    assert!(matches!(next(&mut stream).await, StreamItem::Event { .. }));
    assert_eq!(
        server.paths(),
        [
            "/rider/events?cursor=r1%3A3%3A4",
            "/rider/events?cursor=r1%3A9%3A8"
        ]
    );
}
