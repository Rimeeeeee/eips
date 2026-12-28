//! Borrowed proof claims and leading-prefix validation.

use crate::{Eip8141Error, Frame};
use alloy_primitives::Address;

/// A proof frame's encoded claim and witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofClaim<'a> {
    /// Both length bytes followed by the key and the encoded message.
    pub encoded: &'a [u8],
    /// Nonzero signer or program key.
    pub key: &'a [u8],
    /// Message, possibly a sentinel for the transaction's signing hash.
    pub msg: &'a [u8],
    /// Witness bytes after the encoded claim.
    pub proof: &'a [u8],
}

impl<'a> ProofClaim<'a> {
    /// Parses the length-prefixed claim without authenticating its proof.
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let [key_len, msg_len, ..] = data else { return None };
        if !(32..=64).contains(key_len) || !(32..=64).contains(msg_len) {
            return None;
        }
        let msg_start = 2 + usize::from(*key_len);
        let end = msg_start + usize::from(*msg_len);
        let encoded = data.get(..end)?;
        let key = &encoded[2..msg_start];
        if key.iter().all(|byte| *byte == 0) {
            return None;
        }
        Some(Self { encoded, key, msg: &encoded[msg_start..], proof: &data[end..] })
    }

    /// Returns whether the message encodes the 32-byte or 40-byte signing hash.
    pub fn uses_signing_hash(self) -> bool {
        matches!(self.msg.len(), 32 | 40) && self.msg.iter().all(|byte| *byte == 0)
    }

    /// Resolves a signing-hash sentinel and preserves all other messages as encoded.
    pub fn resolved_message<'b>(&'b self, signing_hash: &'b [u8; 40]) -> &'b [u8] {
        if self.uses_signing_hash() { &signing_hash[..self.msg.len()] } else { self.msg }
    }
}

/// Returns whether an address is reserved for native proof-frame verification.
/// Ordinary message calls to these addresses must halt instead of executing code.
pub const fn is_protocol_verifier(address: Address) -> bool {
    protocol_proof_length(address).is_some()
}

/// Returns the fixed witness length for a protocol verifier, excluding the claim prefix.
/// Returns `None` for contract verifiers and ordinary precompiles.
pub const fn protocol_proof_length(address: Address) -> Option<usize> {
    match address {
        crate::SECP256K1_VERIFIER => Some(crate::SECP256K1_SIGNATURE_LENGTH),
        crate::LEANSPHINCS_VERIFIER => Some(crate::LEANSPHINCS_SIGNATURE_LENGTH),
        _ => None,
    }
}

/// Validates every proof frame and requires them to form a leading prefix.
///
/// Returns the number of proof frames, including zero. It does not execute verifiers.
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
    use alloy_primitives::{Address, Bytes, U256, address};

    fn proof(flags: u8, explicit: bool) -> Frame {
        let mut data = vec![0; 69];
        data[..3].copy_from_slice(&[32, 32, 1]);
        data[34] = u8::from(explicit);
        Frame { mode: FrameMode::Proof, flags, data: Bytes::from(data), ..Default::default() }
    }

    #[test]
    fn proof_claim_parsing_and_message_resolution() {
        assert_eq!(crate::MIN_PROOF_CLAIM_LENGTH, 66);
        assert_eq!(protocol_proof_length(crate::LEANSPHINCS_VERIFIER), Some(6_772));
        assert_eq!(
            protocol_proof_length(address!("00000000000000000000000000000000000081a2")),
            None
        );
        assert_eq!(ProofClaim::parse(&[0; 65]), None);
        let frame = proof(0, false);
        let claim = frame.proof().unwrap();
        assert_eq!(claim.proof, &[0, 0, 0]);
        let hash = [7; 40];
        assert_eq!(claim.resolved_message(&hash), &hash[..32]);
        assert_eq!(claim.msg, &[0; 32]);
        let frame = proof(0, true);
        let claim = frame.proof().unwrap();
        assert_eq!(claim.resolved_message(&hash), claim.msg);
    }

    #[test]
    fn mode_three_roundtrips_and_other_unknown_modes_are_rejected() {
        let frame = Frame { target: Address::ZERO.into(), ..proof(0, false) };
        let encoded = alloy_rlp::encode(&frame);
        assert_eq!(alloy_rlp::decode_exact::<Frame>(&encoded).unwrap(), frame);
        assert_eq!(FrameMode::try_from_u8(3), Some(FrameMode::Proof));
        assert_eq!(FrameMode::try_from_u8(5), None);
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
        assert_eq!(validate_proof_prefix(&[proof(0, false), proof(0, true)]), Ok(2));
        assert_eq!(
            validate_proof_prefix(&[proof(0, false), proof(0, true), Frame::default()]),
            Ok(2)
        );
        assert_eq!(
            validate_proof_prefix(&[proof(0, false), Frame::default(), proof(0, true)]),
            Err(Eip8141Error::InvalidProof("proof frames must form a leading prefix"))
        );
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
        frame.data = frame.data.slice(..66);
        assert_eq!(frame.validate_proof_fields(), Ok(()));
        assert!(frame.proof().unwrap().proof.is_empty());
        frame.data = frame.data.slice(..65);
        assert_eq!(
            frame.validate_proof_fields(),
            Err(Eip8141Error::InvalidProof("invalid proof claim"))
        );
        let mut data = vec![0; 66];
        data[..2].copy_from_slice(&[32, 32]);
        frame.data = data.into();
        assert_eq!(
            frame.validate_proof_fields(),
            Err(Eip8141Error::InvalidProof("invalid proof claim"))
        );
    }
}
