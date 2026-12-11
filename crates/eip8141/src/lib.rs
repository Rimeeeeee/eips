//! [EIP-8141] frame types, proof claims and their SSZ encoding.
//!
//! PROOF frames carry an encoded key, message, and proof length in their data. The proofs travel
//! beside the payload, one per proof frame. A zero message denotes the canonical transaction
//! signing hash. Parsing a claim does not authenticate it. Validate the frame fields and leading
//! proof prefix before executing a verifier, and trust a claim only after that call succeeds.
//!
//! Frame discriminants are decoded independently of fork activation. Consumers must select
//! the active protocol before executing them.
//!
//! This follows the SSZ draft [ethereum/EIPs#12845] at `f3d69cf`, which item docs link to.
//!
//! [EIP-8141]: https://eips.ethereum.org/EIPS/eip-8141
//! [ethereum/EIPs#12845]: https://github.com/ethereum/EIPs/pull/12845
#![cfg_attr(not(feature = "std"), no_std)]

#[allow(unused_imports)]
#[macro_use]
extern crate alloc;

#[macro_use]
mod macros;

mod calldata;
pub use calldata::calldata_tokens;

mod error;
pub use error::Eip8141Error;

#[cfg(feature = "serde")]
mod serde_utils;

pub mod constants;
pub use constants::*;

mod frame;
pub use frame::*;

mod receipt;
pub use receipt::*;

mod proof;
pub use proof::*;

pub mod ssz;
