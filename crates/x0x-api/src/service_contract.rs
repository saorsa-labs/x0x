//! The `x0xd service --version` probe line (docs/x0xd-service-contract.md).
//!
//! An `x0xd` that has the `service` and `admin` subcommands answers
//! `x0xd service --version` with `x0xd <version> service-contract <n>`.
//! An older `x0xd` answers the same argv with its plain `--version` line,
//! `x0xd <version>`, and exits without starting the daemon.

/// The word that marks a probe line from an `x0xd` with the service contract.
pub const CONTRACT_TOKEN: &str = "service-contract";

/// The contract revision this tree speaks.
pub const CONTRACT_VERSION: u32 = 1;

/// The line `x0xd service --version` prints.
pub fn version_line(x0xd_version: &str) -> String {
    format!("x0xd {x0xd_version} {CONTRACT_TOKEN} {CONTRACT_VERSION}")
}

/// What a probe line says about the `x0xd` that printed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeLine<'a> {
    /// The `x0xd` has the service contract at revision `contract`.
    Contract {
        /// The `x0xd` version.
        x0xd_version: &'a str,
        /// The contract revision.
        contract: u32,
    },
    /// The `x0xd` printed only its version: it has no `service` subcommand.
    Legacy {
        /// The `x0xd` version.
        x0xd_version: &'a str,
    },
    /// The output is not an `x0xd` version line.
    Unrecognised,
}

/// Parse the first line of `x0xd service --version` stdout.
pub fn parse_version_line(stdout: &str) -> ProbeLine<'_> {
    let line = stdout.lines().next().unwrap_or_default();
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        ["x0xd", version] => ProbeLine::Legacy {
            x0xd_version: version,
        },
        ["x0xd", version, token, contract] if *token == CONTRACT_TOKEN => match contract.parse() {
            Ok(contract) => ProbeLine::Contract {
                x0xd_version: version,
                contract,
            },
            Err(_) => ProbeLine::Unrecognised,
        },
        _ => ProbeLine::Unrecognised,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_line_round_trips() {
        let line = version_line("0.62.1");
        assert_eq!(line, "x0xd 0.62.1 service-contract 1");
        assert_eq!(
            parse_version_line(&format!("{line}\n")),
            ProbeLine::Contract {
                x0xd_version: "0.62.1",
                contract: 1
            }
        );
    }

    #[test]
    fn plain_version_line_is_legacy() {
        assert_eq!(
            parse_version_line("x0xd 0.62.1\n"),
            ProbeLine::Legacy {
                x0xd_version: "0.62.1"
            }
        );
    }

    #[test]
    fn other_output_is_unrecognised() {
        for stdout in [
            "",
            "\n",
            "x0x 0.62.1",
            "x0xd",
            "x0xd 0.62.1 service-contract",
            "x0xd 0.62.1 service-contract one",
            "x0xd 0.62.1 other 1",
            "USAGE:\n    x0xd [OPTIONS]",
        ] {
            assert_eq!(
                parse_version_line(stdout),
                ProbeLine::Unrecognised,
                "{stdout:?}"
            );
        }
    }
}
