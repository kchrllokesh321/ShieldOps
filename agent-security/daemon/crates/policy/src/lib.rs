//! Deterministic local policy engine.
//!
//! The engine runs inside the privileged daemon, independent of any AI application or model.
//! It evaluates offline against the last accepted bundle (or [`PolicyBundle::default_observe`]
//! when none has been received) and never executes anything.

mod builtin;
mod bundle;
mod engine;
pub mod paths;

pub use builtin::protected_paths;
pub use bundle::{
    Effect, MinConfidence, Mode, Objects, PolicyBundle, PolicyError, PortRange, Rule, Subjects,
    BUILTIN_PREFIX, POLICY_SCHEMA_VERSION,
};
pub use engine::{Decision, Engine, Outcome, Verdict};
pub use paths::TargetOs;
