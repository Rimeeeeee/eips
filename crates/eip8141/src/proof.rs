//! Proof claims and leading-prefix validation.

use crate::{Eip8141Error, Frame, PROOF_CLAIM_LENGTH, PROOF_DATA_LENGTH};
use alloy_primitives::B256;

/// A claim's encoded key and message together with the length of its proof.
///
/// The proof itself travels beside the payload, at the index of its frame. A zero message
/// denotes the transaction's canonical signing hash. Parsing does not authenticate a claim: it
/// is verified only after its verifier call succeeds.
///
/// Spec: <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L245-L262>.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofClaim {
    /// Signer or program key. For leanSPHINCS this is `keccak256(public_key)`.
    /// A valid proof frame requires a nonzero key.
    pub key: B256,
    /// Encoded message; zero denotes the canonical signing hash.
    pub msg: B256,
    /// Byte length of the proof.
    pub proof_len: u32,
}

impl ProofClaim {
    /// Parses `key || msg || proof_len`, returning `None` for data of another length.
    pub fn parse(data: &[u8]) -> Option<Self> {
        if data.len() != PROOF_DATA_LENGTH {
            return None;
        }
        let (claim, proof_len) = data.split_at(PROOF_CLAIM_LENGTH);
        Some(Self {
            key: B256::from_slice(&claim[..32]),
            msg: B256::from_slice(&claim[32..]),
            proof_len: u32::from_be_bytes(proof_len.try_into().ok()?),
        })
    }

    /// Resolves a zero encoded message without changing the introspectable claim.
    pub fn resolved_message(self, signature_hash: B256) -> B256 {
        if self.msg.is_zero() { signature_hash } else { self.msg }
    }
}

/// Returns whether an address is reserved for native proof-frame verification.
/// Ordinary message calls to these addresses must halt instead of executing code.
pub const fn is_protocol_verifier(address: alloy_primitives::Address) -> bool {
    protocol_proof_length(address).is_some()
}

/// Returns the fixed proof length for a protocol verifier.
/// Returns `None` for contract verifiers and ordinary precompiles.
pub const fn protocol_proof_length(address: alloy_primitives::Address) -> Option<usize> {
    match address {
        crate::SECP256K1_VERIFIER => Some(crate::SECP256K1_SIGNATURE_LENGTH),
        crate::P256_VERIFIER => Some(crate::P256_SIGNATURE_LENGTH),
        crate::LEANSPHINCS_VERIFIER => {
            Some(crate::LEANSPHINCS_PUBLIC_KEY_LENGTH + crate::LEANSPHINCS_SIGNATURE_LENGTH)
        }
        _ => None,
    }
}

/// Validates every proof frame and requires them to form a leading prefix.
///
/// Returns the number of proof frames, including zero. It does not execute verifiers.
///
/// Spec: <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L212-L219>.
pub fn validate_proof_prefix(frames: &[Frame]) -> Result<usize, Eip8141Error> {
    let count = frames.iter().take_while(|frame| frame.mode.is_proof()).count();
    for frame in &frames[..count] {
        frame.validate_proof_fields()?;
    }
    if frames[count..].iter().any(|frame| frame.mode.is_proof()) {
        return Err(Eip8141Error::InvalidProof("proof frames must form a leading prefix"));
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FrameMode;
    use alloy_primitives::{Address, Bytes, U256};

    fn proof(flags: u8, explicit: bool) -> Frame {
        let mut data = vec![0; PROOF_DATA_LENGTH];
        data[0] = 1;
        data[32] = u8::from(explicit);
        data[67] = 3;
        Frame {
            mode: FrameMode::Proof,
            flags,
            target: crate::SECP256K1_VERIFIER,
            data: Bytes::from(data),
            ..Default::default()
        }
    }

    #[test]
    fn proof_claim_parsing_and_message_resolution() {
        assert_eq!(protocol_proof_length(crate::LEANSPHINCS_VERIFIER), Some(5_682));
        assert_eq!(ProofClaim::parse(&[0; 67]), None);
        assert_eq!(ProofClaim::parse(&[0; 69]), None);
        let frame = proof(0, false);
        let claim = frame.proof().unwrap();
        assert_eq!(claim.proof_len, 3);
        let hash = B256::repeat_byte(7);
        assert_eq!(claim.resolved_message(hash), hash);
        assert_eq!(claim.msg, B256::ZERO);
        let frame = proof(0, true);
        let claim = frame.proof().unwrap();
        assert_eq!(claim.resolved_message(hash), claim.msg);
    }

    #[test]
    fn flags_are_specific_to_the_frame_mode() {
        for flags in 0..=u8::MAX {
            let frame = proof(flags, true);
            assert_eq!(frame.validate_proof_fields().is_ok(), flags == 0);
            let ordinary = Frame { flags, ..Default::default() };
            assert_eq!(ordinary.has_reserved_flags(), flags & !7 != 0);
        }
    }

    #[test]
    fn proof_fields_and_prefix_are_enforced() {
        assert_eq!(validate_proof_prefix(&[]), Ok(0));
        assert_eq!(validate_proof_prefix(&[proof(0, false), Frame::default()]), Ok(1));
        assert_eq!(
            validate_proof_prefix(&[Frame::default(), proof(0, false)]),
            Err(Eip8141Error::InvalidProof("proof frames must form a leading prefix"))
        );
        assert_eq!(
            proof(8, false).validate_proof_fields(),
            Err(Eip8141Error::InvalidProof("flags are not valid for PROOF"))
        );
        let mut frame = proof(0, false);
        frame.value = U256::from(1);
        assert_eq!(
            frame.validate_proof_fields(),
            Err(Eip8141Error::InvalidProof("value and state gas must be zero"))
        );
        frame.value = U256::ZERO;
        frame.limits.state = 1;
        assert_eq!(
            frame.validate_proof_fields(),
            Err(Eip8141Error::InvalidProof("value and state gas must be zero"))
        );
        frame.limits.state = 0;
        frame.target = Address::ZERO;
        assert_eq!(
            frame.validate_proof_fields(),
            Err(Eip8141Error::InvalidProof("verifier must be nonzero"))
        );
        frame.data = Bytes::from(vec![0; PROOF_DATA_LENGTH]);
        assert_eq!(
            frame.validate_proof_fields(),
            Err(Eip8141Error::InvalidProof("key must be nonzero"))
        );
        frame.data = Bytes::from(vec![1; PROOF_DATA_LENGTH - 1]);
        assert_eq!(
            frame.validate_proof_fields(),
            Err(Eip8141Error::InvalidProof("expected mode PROOF and 68 data bytes"))
        );
    }
}
