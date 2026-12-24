//! The example apps read state on connect, on `resync` and on a matching push
//! event, and never on a timer.
#![allow(clippy::expect_used)]

fn drive(app: &str) {
    let root = env!("CARGO_MANIFEST_DIR");
    let output = std::process::Command::new("node")
        .arg(format!("{root}/tests/example_apps_push.js"))
        .arg(format!("{root}/examples/apps/{app}.html"))
        .output()
        .expect("node is required for this test");
    assert!(
        output.status.success(),
        "{app}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn drop_app_is_push_driven() {
    drive("x0x-drop");
}

#[test]
fn board_app_is_push_driven() {
    drive("x0x-board");
}

#[test]
fn network_app_is_push_driven() {
    drive("x0x-network");
}

#[test]
fn swarm_app_is_push_driven() {
    drive("x0x-swarm");
}
