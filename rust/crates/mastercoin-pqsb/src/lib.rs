//! # mastercoin-pqsb — clean-room PQSB-SegWit prototype (issue #65)
//!
//! ## SECURITY LEVEL, UP FRONT
//!
//! A lock built from this crate's design targets **80–96 bits of classical
//! forgery resistance while a spend is unconfirmed in the mempool**
//! (the configured [`SecurityProfile`]), and **~150-bit classical
//! security at rest** before anything is revealed. The in-flight window
//! is the deliberate price of standard P2WSH mempool relay. This crate is
//! the *operational-spend* line; **Config A QSB remains Mastercoin's
//! high-assurance treasury line** and is not superseded by anything here.
//! Full derivation: `doc/mastercoin/PQSB-SEGWIT-DESIGN.md` section 4 and
//! `contrib/mastercoin/tools/pqsb_gate2_math.py`.
//!
//! ## Status (sub-job 1 of 3)
//!
//! This is a skeleton: public types, parameter validation, security
//! accounting, nonce-space rules, the one-time-use state machine, and
//! prover/verifier/grinder **interfaces whose only implementations are
//! fail-closed stubs** that refuse every spend. No witness script is
//! built and no signature material exists yet. Sub-job 2 fills in the
//! prover/verifier/grinder; sub-job 3 proves Omni sender attribution on
//! regtest (Gate 1). Nothing here can move funds.
//!
//! ## Clean-room provenance (Gate 3 hard rule)
//!
//! Licence: MIT (workspace). This crate is original work written for
//! Mastercoin. Upstream EspressoSystems PQSB source carries **no
//! licence** and was **not opened, read, translated, copied, or
//! paraphrased** for this code — in particular not the solver's
//! secret-scalar table or search loop, which sub-job 2 will implement
//! from the published predicate definition alone. Published specification
//! sources used (see the design doc, section 6, for full citations):
//!
//! 1. gets, Fisch, Buenz (Espresso Systems), "Practical Quantum Safe
//!    Bitcoin", Delving Bitcoin topic 3228, 2026-12-05.
//! 2. gets, Fisch, Buenz, "Practical Quantum-Safe Bitcoin Without Soft
//!    Forks" (paper linked from source 1).
//! 3. Decentralized Thoughts, "Post-Quantum Bitcoin Without a Soft Fork:
//!    Introspection Signatures and the Distance Puzzle", 2026-12-07.
//! 4. BIP 141/143/68/125; in-repo QSB design record (context only).
//!
//! If a behavior turns out to be knowable only from Espresso source, the
//! rule is to stop and report the gap — never to read the source. The one
//! known such-shaped gap is documented on [`script`]: the exact
//! witness-script stack schedule must be transcribed from the paper's
//! section 6.4 text (a published source) by sub-job 2.

pub mod distance;
pub mod error;
pub mod grinder;
pub mod lock;
pub mod nonce;
pub mod params;
pub mod prover;
pub mod script;
pub mod verifier;

pub use error::PqsbError;
pub use lock::{LockState, OneTimeLock};
pub use params::{PqsbParams, SecurityProfile};
