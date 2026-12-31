//! Shared local Unix-socket HTTP mock daemon for integration tests (#2437 X9b).
//!
//! Uses short `/tmp` tempdirs on Unix so macOS `sun_path` (103-byte limit) is
//! never exceeded even when tests create `Library/Application Support/x0x-*`.

#![cfg(unix)]
#![allow(dead_code)]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

/// Create a short temporary directory under `/tmp` so `<dir>/.../api.sock`
/// stays well below macOS's 103-byte `sun_path` limit.
pub fn short_tempdir(prefix: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .unwrap_or_else(|_| tempfile::tempdir().expect("tempdir"))
}

/// Recorded HTTP request received on a [`LocalSocketMock`].
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub auth: Option<String>,
    pub host: Option<String>,
    pub body: String,
}

/// In-process HTTP/1.1 mock listening on `<instance_dir>/api.sock` (mode `0600`).
pub struct LocalSocketMock {
    socket_path: PathBuf,
    seen: Arc<Mutex<Vec<RecordedRequest>>>,
}

impl LocalSocketMock {
    /// Bind `<instance_dir>/api.sock` (mode `0600`) and respond to every
    /// HTTP/1.1 request using `handler(req) -> (status_line, json_body)`.
    pub fn start<F>(instance_dir: &Path, handler: F) -> Self
    where
        F: Fn(&RecordedRequest) -> (&'static str, String) + Send + Sync + 'static,
    {
        let socket_path = instance_dir.join("api.sock");
        let _ = std::fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path).expect("bind mock api.sock");
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 api.sock");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let handler = Arc::new(handler);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                serve_one(stream, &sink, &*handler);
            }
        });
        Self { socket_path, seen }
    }

    /// Return all recorded requests received so far.
    pub fn requests(&self) -> Vec<RecordedRequest> {
        self.seen.lock().expect("mock lock").clone()
    }

    /// Path to the bound Unix socket.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for LocalSocketMock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

fn serve_one<F>(mut stream: UnixStream, sink: &Mutex<Vec<RecordedRequest>>, handler: &F)
where
    F: Fn(&RecordedRequest) -> (&'static str, String),
{
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break Some(pos + 4);
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let Some(end) = header_end else { return };
    let header_text = String::from_utf8_lossy(&buf[..end]);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let mut auth = None;
    let mut host = None;
    let mut content_length = 0usize;
    for line in lines.take_while(|l| !l.is_empty()) {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if k.eq_ignore_ascii_case("authorization") {
                auth = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("host") {
                host = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse().unwrap_or(0);
            }
        }
    }
    let target = end.saturating_add(content_length);
    while buf.len() < target {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = String::from_utf8_lossy(&buf[end..buf.len().min(target)]).into_owned();
    let recorded = RecordedRequest {
        method,
        path,
        auth,
        host,
        body,
    };
    sink.lock().expect("mock lock").push(recorded.clone());
    let (status, resp_body) = handler(&recorded);
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}
