//! bundler-sim: a seeded, deterministic discrete-event simulation of the Yugen bundler
//! (`bundler-core`) with mock proofs. See `docs/sim.md` for the model.

pub mod dispatch;
pub mod pull;
pub mod samples;
pub mod sim;

pub use samples::{synthetic, Profile, Rng, Samples, PROFILES, SYNTHETIC_DEFAULT};
pub use sim::{burst, burst_cfg, burst_report, burst_with, workers_needed, workers_needed_cfg, Params, Report, Sim, burst_report_card, workers_needed_card, Card, autoscale_report, autoscale_report_card};
