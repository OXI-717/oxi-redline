//! Shared contracts and safety primitives of oxi-redline.
//!
//! The JSON Schemas in `schemas/v1/` are the source of truth. This crate mirrors
//! them as strict Rust types and adds the semantic rules a schema cannot express.

pub mod contracts;
pub mod handshake;
pub mod identity;
pub mod json;
pub mod ndjson;
pub mod net;
pub mod readiness;
pub mod sanitize;
pub mod secret;
pub mod session;
pub mod time;

pub use contracts::{Contract, ContractError, SCHEMA_VERSION};
pub use identity::{FindingIdentity, sha256_hex};
pub use ndjson::{FrameError, FrameReader, MAX_LINE_BYTES, encode_frame};
pub use net::{Cidr, IpClass, ScopeError, ScopePolicy, classify, is_global_unicast};
pub use sanitize::{
    EvidenceSlice, MAX_SLICE_BYTES, prepare_evidence, sanitize_argv, sanitize_before_hash,
};
pub use secret::SecretString;
