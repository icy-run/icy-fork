#![forbid(unsafe_code)]

//! Amazon Ads MCP authorization guardrail, hardware FIDO2 assertion verification,
//! and offline spend-receipt verification for `icy`.

pub mod args;
pub mod bid_cap;
pub mod contracts;
pub mod fido2;
pub mod packet;
pub mod policy;
pub mod preflight;
pub mod spend_receipt;

pub use bid_cap::*;
pub use contracts::*;
