//! [EIP-8141] constants.
//!
//! [EIP-8141]: https://eips.ethereum.org/EIPS/eip-8141

use alloy_primitives::{Address, U256, hex};

/// Identifier for EIP-8141 frame transactions.
pub const FRAME_TX_TYPE: u8 = 0x06;

/// Intrinsic gas cost for an EIP-8141 frame transaction.
pub const FRAME_TX_INTRINSIC_COST: u64 = 12_000;

/// Maximum value of either fee field in an EIP-8141 transaction.
pub const MAX_FRAME_FEE: U256 = U256::from_limbs([u64::MAX, u64::MAX, 0, 0]);

/// Fixed gas cost charged per frame.
pub const FRAME_TX_PER_FRAME_COST: u64 = 475;

/// Cost of a nonzero-value frame with an explicit target other than the sender.
///
/// This is EIP-2780's `TX_VALUE_COST`, referenced by EIP-8141.
pub const TX_VALUE_COST: u64 = 6_000;

/// Standard gas charged per frame transaction calldata token.
///
/// This matches `GasCosts.TX_DATA_TOKEN_STANDARD` in the execution-specs EIP-8141 draft.
pub const FRAME_TX_DATA_TOKEN_STANDARD_COST: u64 = 4;

/// Total-cost floor charged per frame transaction calldata token.
///
/// EIP-7976 raises this from 10 to 16 and counts every calldata byte as four
/// floor tokens, producing a uniform 64 gas floor per byte.
pub const FRAME_TX_TOTAL_COST_FLOOR_PER_TOKEN: u64 = 16;

/// Bytes the floor counts per frame besides its data: mode, flags, target, limits and value.
pub const FRAME_FLOOR_FIXED_LENGTH: usize = 70;

/// Floor gas charged per byte counted by [`Frame::floor_len`](crate::Frame::floor_len).
pub const FRAME_TX_FLOOR_GAS_PER_BYTE: u64 = 4 * FRAME_TX_TOTAL_COST_FLOOR_PER_TOKEN;

/// Floor gas charged per byte of a fixed-length protocol-verifier signature.
pub const SIGNATURE_FLOOR_GAS_PER_BYTE: u64 = 48;

/// Protocol entry point caller used by `DEFAULT` and `VERIFY` frames.
pub const ENTRY_POINT: Address = Address::new(hex!("00000000000000000000000000000000000000aa"));

/// Address of the canonical expiry verifier, deployed as an ordinary contract.
pub const EXPIRY_VERIFIER: Address = Address::new(hex!("81413f0cF12e9b6a49B1D0439E081c577D57FfFf"));

/// Calldata length, in bytes, for expiry verifier frames.
pub const EXPIRY_DATA_LENGTH: usize = 8;

/// Maximum number of frames in a frame transaction.
pub const MAX_FRAMES: usize = 64;

/// Order of the secp256k1 curve used by EIP-8141 signatures.
pub const SECP256K1N: U256 =
    U256::from_be_bytes(hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"));

/// Byte length of a secp256k1 protocol proof: `v || r || s`.
pub const SECP256K1_SIGNATURE_LENGTH: usize = 65;

/// Maximum validation work for public mempool admission.
pub const MAX_VERIFY_GAS: u64 = 100_000;

/// Maximum state gas budget across a public-mempool validation prefix.
pub const MAX_VERIFY_STATE_GAS: u64 = 500_000;

/// Maximum pending public-mempool transactions using any non-canonical paymaster.
pub const MAX_PENDING_TXS_USING_NON_CANONICAL_PAYMASTER: usize = 1;

/// Canonical expiry verifier runtime bytecode.
pub const EXPIRY_VERIFIER_RUNTIME: [u8; 26] =
    hex!("60083614600a575f5ffd5b5f3560c01c4211601657005b5f5ffd");

/// Approval flag mask for extracting the allowed approval scope from frame flags.
pub const APPROVE_SCOPE_MASK: u8 = 0x03;

/// Atomic batch frame flag.
pub const ATOMIC_BATCH_FLAG: u8 = 0x04;

/// Mask of flag bits permitted on ordinary, non-proof frames.
pub const FRAME_FLAGS_MASK: u8 = APPROVE_SCOPE_MASK | ATOMIC_BATCH_FLAG;

/// SSZ signing domain type of frame transactions.
pub const DOMAIN_FRAME_TX: [u8; 4] = hex!("06000008");

/// Maximum number of topics in a log.
pub const MAX_TOPICS_PER_LOG: usize = 4;

/// Flags permitted on PROOF frames.
pub const PROOF_FLAGS_MASK: u8 = 0;

/// Minimum encoded claim size, including the two length bytes.
pub const MIN_PROOF_CLAIM_LENGTH: usize = 66;

/// Maximum encoded claim size, including the two length bytes.
pub const MAX_PROOF_CLAIM_LENGTH: usize = 130;

/// Byte length of a leanSPHINCS public key.
pub const LEANSPHINCS_PUBLIC_KEY_LENGTH: usize = 40;

/// Byte length of a leanSPHINCS signature with the devnet-1 parameters.
pub const LEANSPHINCS_SIGNATURE_LENGTH: usize = 6_772;

/// Provisional Hegotá devnet-0 address of the claim-only secp256k1 protocol verifier.
pub const SECP256K1_VERIFIER: Address =
    Address::new(hex!("00000000000000000000000000000000000081a1"));

/// Provisional Hegotá devnet-0 address of the claim-only leanSPHINCS protocol verifier.
pub const LEANSPHINCS_VERIFIER: Address =
    Address::new(hex!("00000000000000000000000000000000000081a3"));

/// Reserved address designating the native default account code.
pub const DEFAULT_ACCOUNT: Address = Address::new(hex!("0000000000000000000000000000000000008141"));

/// Selector for the native default account's set-key operation.
pub const SET_KEY_SELECTOR: [u8; 1] = [0x01];

/// First storage word of the native default account's verifier and key.
pub const DEFAULT_ACCOUNT_KEY_SLOT: U256 =
    U256::from_be_bytes(hex!("4cf110af0614b7abfdf5bfd60516d2af6541bc1d8bea938b4179b8d8c495c500"));

/// Selector for the default account's set-delegate operation.
pub const SET_DELEGATE_SELECTOR: [u8; 1] = [0x00];

/// Selector followed by the 20-byte delegate address.
pub const SET_DELEGATE_DATA_LENGTH: usize = 21;

/// Selector for the default account's vouch operation.
pub const VOUCH_SELECTOR: [u8; 1] = [0x02];

/// Selector followed by the 32-byte vouch key and 32-byte value.
pub const VOUCH_DATA_LENGTH: usize = 65;
