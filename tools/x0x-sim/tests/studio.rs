//! Runs the simulator CLI under `cargo test`, for hosts where only `cargo test` is
//! allowed: `cargo test --release --test studio -- sweep --n 100`. A `+` argument
//! separates several commands. No arguments: no-op.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    for command in args.split(|a| a == "+") {
        let name = command.first().map(String::as_str);
        if !matches!(name, Some("run" | "sweep" | "calibrate" | "partitions")) {
            continue;
        }
        println!("\n>>> {}", command.join(" "));
        if x0x_sim::cli::main(command.to_vec()) != ExitCode::SUCCESS {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}
