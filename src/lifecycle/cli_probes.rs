//! Gives `x0x user-id adopt` the checks for a running x0xd.

use crate::cli::commands::user_id::{register_daemon_probes, DaemonProbes};
use crate::lifecycle::service;
use crate::server::InstanceLock;

pub(crate) fn register() {
    register_daemon_probes(DaemonProbes {
        supervisor_would_respawn: service::supervisor_would_respawn,
        live_pid: service::live_instance_x0xd_pid,
        instance_lock_held: InstanceLock::is_held,
    });
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::cli::commands::test_support::AdoptFixture;
    use crate::cli::commands::user_id::{adopt_blocker, registered_daemon_probes};
    use crate::file_lock::{open_lock_file, try_lock_exclusive};

    /// The registered probes, except the supervisor probe: it reads the
    /// launchd or systemd state of the host that runs the test.
    fn unsupervised_probes() -> DaemonProbes {
        register();
        DaemonProbes {
            supervisor_would_respawn: |_, _| false,
            ..registered_daemon_probes().expect("probes are registered")
        }
    }

    /// `x0x` runs every command in `run_cli_runtime`, so this is the
    /// registration that a real `x0x user-id adopt` uses.
    #[test]
    fn the_cli_runtime_registers_the_real_probes() {
        let probes = crate::server::run_cli_runtime(|| async { registered_daemon_probes() })
            .expect("CLI runtime")
            .expect("the CLI runtime registers the probes");
        assert!(std::ptr::fn_addr_eq(
            probes.supervisor_would_respawn,
            service::supervisor_would_respawn as fn(Option<&str>, &Path) -> bool
        ));
        assert!(std::ptr::fn_addr_eq(
            probes.live_pid,
            service::live_instance_x0xd_pid as fn(&Path) -> Option<u32>
        ));
        assert!(std::ptr::fn_addr_eq(
            probes.instance_lock_held,
            InstanceLock::is_held as fn(&Path) -> std::io::Result<bool>
        ));
    }

    #[tokio::test]
    async fn adopt_refuses_while_the_instance_lock_is_held() {
        let fixture = AdoptFixture::new().await;
        let before = fixture.owner_bytes();
        let data_dir = fixture.data_dir();
        let probes = unsupervised_probes();
        let holder = open_lock_file(&data_dir.join("instance.lock")).unwrap();
        assert!(try_lock_exclusive(&holder).unwrap());
        assert_eq!(holder.metadata().unwrap().len(), 0, "no pid is recorded");
        assert_eq!((probes.live_pid)(&data_dir), None);

        let err = fixture
            .adopt(None, |name| adopt_blocker(name, &data_dir, &probes))
            .await
            .expect_err("a held instance lock must block adopt")
            .to_string();
        assert!(err.contains("`x0x stop`"), "{err}");
        assert_eq!(fixture.owner_bytes(), before);
    }

    #[tokio::test]
    async fn adopt_refuses_when_the_instance_lock_cannot_be_checked() {
        let fixture = AdoptFixture::new().await;
        let before = fixture.owner_bytes();
        let data_dir = fixture.data_dir();
        let probes = unsupervised_probes();
        std::fs::create_dir(data_dir.join("instance.lock")).unwrap();
        (probes.instance_lock_held)(&data_dir).expect_err("a directory is not a lock file");

        fixture
            .adopt(None, |name| adopt_blocker(name, &data_dir, &probes))
            .await
            .expect_err("an unknown lock state must block adopt");
        assert_eq!(fixture.owner_bytes(), before);
    }

    #[tokio::test]
    async fn adopt_proceeds_without_a_lock_file_and_does_not_create_one() {
        let fixture = AdoptFixture::new().await;
        let data_dir = fixture.data_dir();
        let probes = unsupervised_probes();
        let report = fixture
            .adopt(None, |name| adopt_blocker(name, &data_dir, &probes))
            .await
            .unwrap();
        assert!(report.copied_source);
        assert!(!data_dir.join("instance.lock").exists());
    }

    #[tokio::test]
    async fn adopt_ignores_a_stale_lock_and_port_file() {
        let fixture = AdoptFixture::new().await;
        let data_dir = fixture.data_dir();
        let probes = unsupervised_probes();
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        std::fs::write(data_dir.join("api.port"), closed.to_string()).unwrap();
        // This test process is alive but is not x0xd, like a recycled pid.
        std::fs::write(
            data_dir.join("instance.lock"),
            std::process::id().to_string(),
        )
        .unwrap();
        let report = fixture
            .adopt(None, |name| adopt_blocker(name, &data_dir, &probes))
            .await
            .unwrap();
        assert!(report.copied_source);
        assert_eq!(
            std::fs::read(&fixture.key).unwrap(),
            std::fs::read(&fixture.source).unwrap()
        );
    }
}
