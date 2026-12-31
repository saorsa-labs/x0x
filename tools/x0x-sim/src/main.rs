use std::process::ExitCode;

fn main() -> ExitCode {
    x0x_sim::cli::main(std::env::args().skip(1).collect())
}
