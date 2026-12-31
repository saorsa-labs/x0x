//! `x0x-sim`: the XX-317 T0 discrete-event simulator. See `README.md` for the model,
//! its inputs and its limits. Development tool only; it shares no code with `x0x`.

pub mod calibrate;
pub mod cli;
pub mod config;
pub mod control;
pub mod dht;
pub mod engine;
pub mod frames;
pub mod gates;
pub mod gossip;
pub mod json;
pub mod metrics;
pub mod queue;
pub mod quic;
pub mod report;
pub mod rng;
pub mod sim;
pub mod upload;

/// Runs one configuration to completion.
pub fn simulate(cfg: config::Config) -> report::Report {
    let mut sim = sim::Sim::new(cfg);
    sim.run();
    report::Report::from_sim(&sim)
}
