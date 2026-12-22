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
    BUILTIN_PREFIX, Effect, MinConfidence, Mode, Objects, POLICY_SCHEMA_VERSION, PolicyBundle,
    PolicyError, PolicySignature, PortRange, Rule, Subjects,
};
pub use engine::{Decision, Engine, Outcome, Verdict};
pub use paths::TargetOs;
