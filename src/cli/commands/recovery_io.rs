//! Secret terminal I/O and process hardening for owner recovery phrases.
//!
//! All phrase display and entry goes through [`SecretPrompter`] (backed by the
//! controlling terminal `/dev/tty` on Unix or `CONIN$`/`CONOUT$` on Windows) or
//! piped stdin (capped at 4 KiB). Nothing secret is ever written to stdout,
//! stderr, JSON reports, tracing events, or error messages.

use std::fs::OpenOptions;
use std::io::{self, IsTerminal, Read, Write};
#[cfg(unix)]
use std::sync::atomic::{AtomicI32, Ordering};

use anyhow::{bail, Context, Result};
use rand::rngs::OsRng;
use rand::RngCore;
use x0x_identity::recovery::{self, RecoveryPhrase, WORD_COUNT};
use zeroize::{Zeroize, Zeroizing};

/// Maximum secret bytes accepted when reading from piped stdin.
pub const MAX_STDIN_SECRET_BYTES: usize = 4096;

/// Maximum bytes accepted for a single confirmation word line from the TTY.
const MAX_CONFIRM_LINE_BYTES: usize = 256;

/// Harden the current process against core dumps and ptrace inspection before
/// generating or reading recovery entropy.
///
/// - Unix: sets `RLIMIT_CORE` to 0 (`0`/`0`).
/// - Linux: additionally calls `prctl(PR_SET_DUMPABLE, 0)`.
///
/// Note: on macOS, system CrashReporter / jetsam and on Windows, WER crash
/// reporting / paging remain OS-level concerns that cannot be completely
/// disabled from unprivileged user space; we still zeroize every buffer
/// promptly.
pub fn harden_process_memory() {
    #[cfg(unix)]
    unsafe {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
    #[cfg(target_os = "linux")]
    unsafe {
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

/// Read up to `max_bytes` from `reader` without `BufReader` residue.
///
/// # Errors
/// Returns an error if reading fails, the input exceeds `max_bytes`, or the
/// input is not valid UTF-8.
pub fn read_bounded_secret<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(Vec::with_capacity(max_bytes));
    let mut chunk = Zeroizing::new([0u8; 256]);
    loop {
        let n = reader
            .read(&mut *chunk)
            .context("failed to read secret input")?;
        if n == 0 {
            break;
        }
        if n > max_bytes.saturating_sub(raw.len()) {
            bail!("secret input exceeds {max_bytes} byte limit");
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let bytes = std::mem::take(&mut *raw);
    match String::from_utf8(bytes) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(err) => {
            let mut bad = err.into_bytes();
            bad.zeroize();
            bail!("secret input must be valid UTF-8");
        }
    }
}

fn read_bounded_line<R: Read>(reader: &mut R, max_bytes: usize) -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(Vec::with_capacity(max_bytes));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        let n = reader
            .read(&mut *byte)
            .context("failed to read confirmation line from terminal")?;
        if n == 0 || byte[0] == b'\n' {
            break;
        }
        if byte[0] == b'\r' {
            continue;
        }
        if raw.len() >= max_bytes {
            bail!("terminal line exceeds {max_bytes} byte limit");
        }
        raw.push(byte[0]);
    }
    let bytes = std::mem::take(&mut *raw);
    match String::from_utf8(bytes) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(err) => {
            let mut bad = err.into_bytes();
            bad.zeroize();
            bail!("terminal input must be valid UTF-8");
        }
    }
}

fn open_controlling_tty() -> io::Result<(std::fs::File, std::fs::File)> {
    #[cfg(unix)]
    {
        let reader = OpenOptions::new().read(true).open("/dev/tty")?;
        let writer = OpenOptions::new().write(true).open("/dev/tty")?;
        Ok((reader, writer))
    }
    #[cfg(windows)]
    {
        let reader = OpenOptions::new().read(true).open("CONIN$")?;
        let writer = OpenOptions::new().write(true).open("CONOUT$")?;
        Ok((reader, writer))
    }
}

const ENTER_ALT_SCREEN: &[u8] = b"\x1b[?1049h\x1b[2J\x1b[H";
const LEAVE_ALT_SCREEN: &[u8] = b"\x1b[2J\x1b[H\x1b[?1049l";

#[cfg(unix)]
static ALT_SCREEN_TTY_FD: AtomicI32 = AtomicI32::new(-1);

#[cfg(unix)]
extern "C" fn handle_sigint_restore_alt_screen(_sig: libc::c_int) {
    let fd = ALT_SCREEN_TTY_FD.swap(-1, Ordering::SeqCst);
    if fd >= 0 {
        unsafe {
            let _ = libc::write(
                fd,
                LEAVE_ALT_SCREEN.as_ptr().cast::<libc::c_void>(),
                LEAVE_ALT_SCREEN.len(),
            );
        }
    }
    unsafe {
        let mut default_sa: libc::sigaction = std::mem::zeroed();
        default_sa.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut default_sa.sa_mask);
        libc::sigaction(libc::SIGINT, &default_sa, std::ptr::null_mut());
        libc::raise(libc::SIGINT);
    }
}

struct AltScreenGuard {
    tty: std::fs::File,
    #[cfg(unix)]
    prev_sigint: Option<libc::sigaction>,
}

impl AltScreenGuard {
    fn enter(mut tty: std::fs::File) -> Result<Self> {
        tty.write_all(ENTER_ALT_SCREEN)
            .context("failed to enter alternate terminal screen")?;
        tty.flush()
            .context("failed to flush alternate terminal screen")?;

        #[cfg(unix)]
        let prev_sigint = {
            use std::os::unix::io::AsRawFd;
            let fd = tty.as_raw_fd();
            ALT_SCREEN_TTY_FD.store(fd, Ordering::SeqCst);
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                let mut old: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = handle_sigint_restore_alt_screen as *const () as usize;
                libc::sigemptyset(&mut sa.sa_mask);
                sa.sa_flags = 0;
                if libc::sigaction(libc::SIGINT, &sa, &mut old) == 0 {
                    Some(old)
                } else {
                    ALT_SCREEN_TTY_FD.store(-1, Ordering::SeqCst);
                    None
                }
            }
        };

        Ok(Self {
            tty,
            #[cfg(unix)]
            prev_sigint,
        })
    }

    fn writer(&mut self) -> &mut std::fs::File {
        &mut self.tty
    }
}

impl Drop for AltScreenGuard {
    fn drop(&mut self) {
        let _ = self.tty.write_all(LEAVE_ALT_SCREEN);
        let _ = self.tty.flush();
        #[cfg(unix)]
        {
            ALT_SCREEN_TTY_FD.store(-1, Ordering::SeqCst);
            if let Some(prev) = self.prev_sigint.take() {
                unsafe {
                    libc::sigaction(libc::SIGINT, &prev, std::ptr::null_mut());
                }
            }
        }
    }
}

/// Separate secret terminal channel so recovery phrases never reach `out`,
/// stdout, stderr, JSON reports, or tracing.
pub trait SecretPrompter {
    /// Whether a controlling terminal is available to display a new phrase.
    fn has_secret_terminal(&self) -> bool;
    /// Display the 24-word recovery phrase on an alternate screen, wait for Enter,
    /// and leave the alternate screen before returning.
    fn show_phrase_and_wait(&mut self, phrase: &RecoveryPhrase) -> Result<()>;
    /// Prompt for one confirmation word at 1-based `position` (`1..=24`).
    fn prompt_confirm_word(&mut self, position: usize) -> Result<Zeroizing<String>>;
    /// Print a non-secret status message to the secret terminal channel.
    fn secret_note(&mut self, message: &str) -> Result<()>;
    /// Read a 24-word recovery phrase (echo-off TTY, or piped stdin capped at 4 KiB).
    fn read_recovery_phrase(&mut self) -> Result<Zeroizing<String>>;
    /// Read a 64-hex seed (echo-off TTY, or piped stdin capped at 4 KiB).
    fn read_seed_hex(&mut self) -> Result<Zeroizing<String>>;
}

/// Production [`SecretPrompter`] backed by `/dev/tty` (Unix) or `CONIN$`/`CONOUT$` (Windows),
/// plus piped `stdin` when `stdin` is not a terminal.
#[derive(Default)]
pub struct TtySecretPrompter;

impl SecretPrompter for TtySecretPrompter {
    fn has_secret_terminal(&self) -> bool {
        open_controlling_tty().is_ok()
    }

    fn show_phrase_and_wait(&mut self, phrase: &RecoveryPhrase) -> Result<()> {
        let (mut tty_in, tty_out) = open_controlling_tty().context(
            "a recovery phrase can only be shown on an interactive terminal (no controlling terminal available)",
        )?;
        let mut guard = AltScreenGuard::enter(tty_out)?;
        {
            let out = guard.writer();
            writeln!(out, "x0x Owner Recovery Phrase (v1)")?;
            writeln!(
                out,
                "Write these 24 words down in order and keep them offline."
            )?;
            writeln!(
                out,
                "Anyone with these words controls your owner identity; x0x does not keep them."
            )?;
            writeln!(out)?;
            for (idx, word) in phrase.words().enumerate() {
                write!(out, "  {:>2}. {:<12}", idx + 1, word)?;
                if (idx + 1) % 4 == 0 {
                    writeln!(out)?;
                }
            }
            writeln!(out)?;
            write!(
                out,
                "Press Enter after you have written all 24 words down..."
            )?;
            out.flush()?;
        }
        let _line = read_bounded_line(&mut tty_in, 64)?;
        drop(guard);
        Ok(())
    }

    fn prompt_confirm_word(&mut self, position: usize) -> Result<Zeroizing<String>> {
        let (_, mut tty_out) = open_controlling_tty()
            .context("no controlling terminal available for recovery phrase confirmation")?;
        write!(tty_out, "Confirm word #{position} (input hidden): ")?;
        tty_out.flush()?;
        let input = rpassword::read_password()
            .map(Zeroizing::new)
            .context("failed to read confirmation word from terminal")?;
        let _ = writeln!(tty_out);
        if input.len() > MAX_CONFIRM_LINE_BYTES {
            bail!("terminal line exceeds {MAX_CONFIRM_LINE_BYTES} byte limit");
        }
        Ok(input)
    }

    fn secret_note(&mut self, message: &str) -> Result<()> {
        if let Ok((_, mut tty_out)) = open_controlling_tty() {
            writeln!(tty_out, "{message}")?;
            tty_out.flush()?;
        } else {
            writeln!(io::stderr(), "{message}")?;
        }
        Ok(())
    }

    fn read_recovery_phrase(&mut self) -> Result<Zeroizing<String>> {
        if !io::stdin().is_terminal() {
            return read_bounded_secret(&mut io::stdin(), MAX_STDIN_SECRET_BYTES);
        }
        let (_, mut tty_out) = open_controlling_tty().context(
            "no controlling terminal available to read recovery phrase; pipe phrase on stdin instead",
        )?;
        write!(
            tty_out,
            "Enter your 24-word recovery phrase (all 24 words on one line, input hidden): "
        )?;
        tty_out.flush()?;
        let input = rpassword::read_password()
            .map(Zeroizing::new)
            .context("failed to read recovery phrase from terminal")?;
        let _ = writeln!(tty_out);
        Ok(input)
    }

    fn read_seed_hex(&mut self) -> Result<Zeroizing<String>> {
        if !io::stdin().is_terminal() {
            return read_bounded_secret(&mut io::stdin(), MAX_STDIN_SECRET_BYTES);
        }
        let (_, mut tty_out) = open_controlling_tty().context(
            "no controlling terminal available to read hex seed; pipe seed on stdin instead",
        )?;
        write!(tty_out, "Enter 64-char hex seed (input hidden): ")?;
        tty_out.flush()?;
        let input = rpassword::read_password()
            .map(Zeroizing::new)
            .context("failed to read seed from terminal")?;
        let _ = writeln!(tty_out);
        Ok(input)
    }
}

/// Pick 3 distinct 1-based word positions in `1..=24` using `OsRng`, sorted ascending.
pub fn pick_three_confirmation_positions() -> [usize; 3] {
    let mut picked = [0usize; 3];
    let mut count = 0usize;
    while count < 3 {
        let mut buf = [0u8; 4];
        OsRng.fill_bytes(&mut buf);
        let candidate = (u32::from_le_bytes(buf) as usize % WORD_COUNT) + 1;
        if !picked[..count].contains(&candidate) {
            picked[count] = candidate;
            count += 1;
        }
    }
    picked.sort_unstable();
    picked
}

/// Display a newly generated recovery phrase and require 3 random word confirmations
/// (up to 3 attempts total) before any key file is written.
///
/// # Errors
/// Returns an error if no controlling terminal is available, terminal I/O fails,
/// or confirmation fails 3 times.
pub fn show_and_confirm_new_phrase(
    phrase: &RecoveryPhrase,
    prompter: &mut dyn SecretPrompter,
) -> Result<()> {
    if !prompter.has_secret_terminal() {
        bail!(
            "a recovery phrase can only be shown on an interactive terminal (no controlling terminal available); nothing was written"
        );
    }
    const MAX_ATTEMPTS: usize = 3;
    for attempt in 1..=MAX_ATTEMPTS {
        prompter.show_phrase_and_wait(phrase)?;
        let positions = pick_three_confirmation_positions();
        let mut all_match = true;
        for pos in positions {
            let answer = prompter.prompt_confirm_word(pos)?;
            let expected = phrase
                .word_at(pos)
                .context("internal error: invalid confirmation word index")?;
            if !recovery::matches_word(&answer, expected) {
                all_match = false;
                break;
            }
        }
        if all_match {
            prompter.secret_note("Recovery phrase saved by you. x0x does not keep it.")?;
            return Ok(());
        }
        if attempt < MAX_ATTEMPTS {
            prompter.secret_note(&format!(
                "Word mismatch — showing the recovery phrase again (attempt {} of {MAX_ATTEMPTS}).",
                attempt + 1
            ))?;
        }
    }
    bail!("recovery phrase confirmation failed after {MAX_ATTEMPTS} attempts; nothing was written")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_bounded_secret_handles_over_256_bytes_utf8_error_and_limit() {
        let big_ok = "word ".repeat(110);
        assert!(big_ok.len() > 256);
        let mut cursor = io::Cursor::new(big_ok.as_bytes());
        let read = read_bounded_secret(&mut cursor, MAX_STDIN_SECRET_BYTES).unwrap();
        assert_eq!(read.as_str(), big_ok);

        let bad_utf8 = b"abandon \xff\xfe\xfd art";
        let mut bad_cursor = io::Cursor::new(&bad_utf8[..]);
        let err = read_bounded_secret(&mut bad_cursor, MAX_STDIN_SECRET_BYTES).unwrap_err();
        let msg = format!("{err:#}");
        assert!(msg.contains("UTF-8"), "{msg}");
        assert!(!msg.contains("abandon"), "{msg}");

        let too_big = [b'x'; 65];
        let mut over_cursor = io::Cursor::new(&too_big[..]);
        let over_err = read_bounded_secret(&mut over_cursor, 64).unwrap_err();
        assert!(format!("{over_err:#}").contains("64 byte limit"));
    }

    #[cfg(unix)]
    #[test]
    fn alt_screen_guard_enter_failure_leaves_sigint_fd_unset() {
        let ro_null = std::fs::File::open("/dev/null").expect("open /dev/null read-only");
        let res = AltScreenGuard::enter(ro_null);
        assert!(res.is_err());
        assert_eq!(ALT_SCREEN_TTY_FD.load(Ordering::SeqCst), -1);
    }
}
