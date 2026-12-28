//! SSZ hash tree roots of frame transactions and receipts, with SHAKE256/320 as in [EIP-8526].
//!
//! [EIP-8526]: https://eips.ethereum.org/EIPS/eip-8526

use alloc::vec::Vec;

use alloy_primitives::{Address, B256, FixedBytes, Log, U256};
use sha3::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};

use crate::{
    DOMAIN_FRAME_TX, Frame, FrameGasUsed, FrameLimits, FrameReceipt, FrameReceiptPayload,
    MAX_TOPICS_PER_LOG, MIN_PROOF_CLAIM_LENGTH, TransactionFees,
};

/// A 40-byte SSZ hash tree root.
pub type Root = FixedBytes<ROOT_LENGTH>;

/// Byte length of a Merkle node and of a leaf chunk.
const ROOT_LENGTH: usize = 40;

/// Selector of the only option of every EIP-8141 union.
const UNION_SELECTOR: u64 = 1;

/// First byte of an SSZ signing preimage, from EIP-6493.
const SIGNING_PREFIX: u8 = 0x81;

/// Byte length of [`signing_preimage`]: the prefix, the payload root and the domain.
pub const SIGNING_PREIMAGE_LENGTH: usize = 1 + 2 * ROOT_LENGTH;

/// Returns the signing preimage of a frame transaction payload root.
pub fn signing_preimage(payload_root: Root) -> [u8; SIGNING_PREIMAGE_LENGTH] {
    let mut preimage = [0; SIGNING_PREIMAGE_LENGTH];
    preimage[0] = SIGNING_PREFIX;
    let (root, domain) = preimage[1..].split_at_mut(ROOT_LENGTH);
    root.copy_from_slice(payload_root.as_slice());
    domain[..DOMAIN_FRAME_TX.len()].copy_from_slice(&DOMAIN_FRAME_TX);
    preimage
}

/// Returns the 40-byte signing hash of a frame transaction payload root.
pub fn signing_hash(payload_root: Root) -> Root {
    shake256_320(&[&signing_preimage(payload_root)])
}

/// Returns the root of a container.
pub fn container_root<const N: usize>(field_roots: [Root; N]) -> Root {
    const { assert!(N > 0) };
    merkleize(field_roots.map(|root| root.0).as_flattened(), N.next_power_of_two().ilog2())
}

/// Returns the root of a progressive container whose fields are all active.
pub fn progressive_container_root<const N: usize>(field_roots: [Root; N]) -> Root {
    const { assert!(N > 0 && N < 64) };
    let root = merkleize_progressive(field_roots.map(|root| root.0).as_flattened());
    hash_pair(root, u64_root((1 << N) - 1))
}

/// Returns the root of a compatible union holding its first option.
pub fn union_root(root: Root) -> Root {
    hash_pair(root, u64_root(UNION_SELECTOR))
}

/// Returns the root of a progressive list from the roots of its elements.
pub fn list_root(element_roots: impl IntoIterator<Item = Root>) -> Root {
    let roots: Vec<[u8; ROOT_LENGTH]> = element_roots.into_iter().map(|root| root.0).collect();
    hash_pair(merkleize_progressive(roots.as_flattened()), u64_root(roots.len() as u64))
}

/// Returns the root of a progressive byte list.
pub fn bytes_root(bytes: &[u8]) -> Root {
    hash_pair(merkleize_progressive(bytes), u64_root(bytes.len() as u64))
}

/// Returns the root of an unsigned integer of up to 64 bits.
pub fn u64_root(value: u64) -> Root {
    padded(&value.to_le_bytes())
}

/// Returns the root of an unsigned integer of up to 256 bits.
pub fn u256_root(value: U256) -> Root {
    padded(&value.to_le_bytes::<32>())
}

/// Returns the root of an address.
pub fn address_root(address: Address) -> Root {
    padded(address.as_slice())
}

/// Returns the root of a 32-byte vector.
pub fn b256_root(value: B256) -> Root {
    padded(value.as_slice())
}

impl Frame {
    /// Returns the hash tree root, which commits to the length of a proof but not to its bytes.
    ///
    /// An empty target is hashed as the `sender` it resolves to.
    pub fn tree_root(&self, sender: Address) -> Root {
        let data_root = if self.mode.is_proof() {
            let (claim, proof) = self.split_proof();
            // Only an invalid frame exceeds 32 bits.
            let proof_len = u32::try_from(proof.len()).unwrap_or(u32::MAX);
            bytes_root(&[claim, &proof_len.to_be_bytes()].concat())
        } else {
            bytes_root(&self.data)
        };
        union_root(progressive_container_root([
            u64_root(u8::from(self.mode).into()),
            u64_root(self.flags.into()),
            address_root(self.resolved_target(sender)),
            self.limits.tree_root(),
            u256_root(self.value),
            data_root,
        ]))
    }

    /// Returns the root of the proof, or `None` for a non-proof frame.
    pub fn proof_root(&self) -> Option<Root> {
        self.mode.is_proof().then(|| bytes_root(self.split_proof().1))
    }

    // Splits the data into claim and proof. An invalid claim is cut at the minimum claim length,
    // so that hashing never fails.
    fn split_proof(&self) -> (&[u8], &[u8]) {
        self.proof().map_or_else(
            || self.data.split_at(self.data.len().min(MIN_PROOF_CLAIM_LENGTH)),
            |claim| (claim.encoded, claim.proof),
        )
    }
}

impl FrameLimits {
    /// Returns the hash tree root.
    pub fn tree_root(&self) -> Root {
        progressive_container_root([u64_root(self.execution), u64_root(self.state)])
    }
}

impl TransactionFees {
    /// Returns the hash tree root.
    pub fn tree_root(&self) -> Root {
        progressive_container_root([
            u256_root(self.max_fee),
            u256_root(self.max_priority_fee_per_gas),
        ])
    }
}

impl FrameGasUsed {
    /// Returns the hash tree root.
    pub fn tree_root(&self) -> Root {
        progressive_container_root([u64_root(self.execution), u64_root(self.state)])
    }
}

impl<L: AsRef<Log>> FrameReceipt<L> {
    /// Returns the hash tree root.
    pub fn tree_root(&self) -> Root {
        union_root(progressive_container_root([
            u64_root(u8::from(self.status).into()),
            self.gas_used.tree_root(),
            list_root(self.logs.iter().map(|log| log_root(log.as_ref()))),
        ]))
    }
}

impl<L: AsRef<Log>> FrameReceiptPayload<L> {
    /// Returns the hash tree root.
    pub fn tree_root(&self) -> Root {
        union_root(progressive_container_root([
            u64_root(self.cumulative_gas_used),
            address_root(self.payer),
            list_root(self.frame_receipts.iter().map(FrameReceipt::tree_root)),
        ]))
    }
}

fn log_root(log: &Log) -> Root {
    container_root([
        address_root(log.address),
        topics_root(log.data.topics()),
        bytes_root(&log.data.data),
    ])
}

// Topics over the limit widen the tree, so a malformed log gets a root of its own.
fn topics_root(topics: &[B256]) -> Root {
    let chunks: Vec<[u8; ROOT_LENGTH]> = topics.iter().map(|topic| b256_root(*topic).0).collect();
    let limit = topics.len().max(MAX_TOPICS_PER_LOG).next_power_of_two();
    hash_pair(merkleize(chunks.as_flattened(), limit.ilog2()), u64_root(topics.len() as u64))
}

// Returns the root of chunks packed in `bytes`, spread over subtrees of 1, 4, 16, ... chunks.
fn merkleize_progressive(bytes: &[u8]) -> Root {
    fn subtrees(bytes: &[u8], depth: u32) -> Root {
        if bytes.is_empty() {
            return Root::ZERO;
        }
        let (subtree, rest) = bytes.split_at(bytes.len().min(capacity(depth)));
        hash_pair(merkleize(subtree, depth), subtrees(rest, depth + 2))
    }
    subtrees(bytes, 0)
}

// Returns the root of a binary tree of `2^depth` chunks, with `bytes` zero-padded to fill it.
fn merkleize(bytes: &[u8], depth: u32) -> Root {
    if bytes.is_empty() {
        return (0..depth).fold(Root::ZERO, |root, _| hash_pair(root, root));
    }
    if depth == 0 {
        return padded(bytes);
    }
    let (left, right) = bytes.split_at(bytes.len().min(capacity(depth - 1)));
    hash_pair(merkleize(left, depth - 1), merkleize(right, depth - 1))
}

// Returns the byte capacity of `2^depth` chunks, saturating where it exceeds `usize`.
fn capacity(depth: u32) -> usize {
    1usize
        .checked_shl(depth)
        .and_then(|chunks| chunks.checked_mul(ROOT_LENGTH))
        .unwrap_or(usize::MAX)
}

fn padded(bytes: &[u8]) -> Root {
    Root::right_padding_from(bytes)
}

fn hash_pair(left: Root, right: Root) -> Root {
    shake256_320(&[left.as_slice(), right.as_slice()])
}

fn shake256_320(parts: &[&[u8]]) -> Root {
    let mut hasher = Shake256::default();
    for part in parts {
        hasher.update(part);
    }
    let mut root = Root::ZERO;
    hasher.finalize_xof().read(root.as_mut_slice());
    root
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FrameMode, FrameStatus};
    use alloy_primitives::{Bytes, address, b256, fixed_bytes};

    #[test]
    fn receipt_matches_spec_vector() {
        let log = |topics: [u8; 2]| {
            Log::new_unchecked(
                address!("2222222222222222222222222222222222222222"),
                topics.map(B256::with_last_byte).to_vec(),
                Bytes::from_static(&[0x00, 0x80, 0xff]),
            )
        };
        let frame = |status, execution, state, logs| FrameReceipt {
            status,
            gas_used: FrameGasUsed { execution, state },
            logs,
        };
        let receipt = FrameReceiptPayload {
            cumulative_gas_used: 0x1d8a8,
            payer: address!("1111111111111111111111111111111111111111"),
            frame_receipts: vec![
                frame(FrameStatus::Success, 0x1f40, 0, vec![]),
                frame(FrameStatus::Success, 0xa028, 0x7d00, vec![log([1, 2]), log([2, 1])]),
                frame(FrameStatus::Failure, 0x7530, 0, vec![]),
                frame(FrameStatus::SkippedAtomicBatch, 0, 0, vec![]),
            ],
        };
        // https://github.com/ethereum/EIPs/blob/3004121604ba5500c51d9fc0b44bea6742a23873/assets/eip-8141/receipt-vectors.json
        assert_eq!(
            receipt.tree_root(),
            fixed_bytes!(
                "61924f6b2302cbf424a09ce078a822c48fd2dac7aee01acc8f5d36f1b61b3fde3a2ad2b69a0d4bf1"
            )
        );
    }

    #[test]
    fn proof_frame_commits_to_proof_length_only() {
        let frame = |proof: &[u8]| {
            let mut data = vec![1; MIN_PROOF_CLAIM_LENGTH];
            data[..2].copy_from_slice(&[32, 32]);
            data.extend_from_slice(proof);
            Frame { mode: FrameMode::Proof, data: data.into(), ..Default::default() }
        };
        let root = |proof| frame(proof).tree_root(Address::ZERO);
        assert_eq!(root(&[1, 2]), root(&[3, 4]));
        assert_ne!(root(&[1, 2]), root(&[1, 2, 0]));
        assert_ne!(frame(&[1, 2]).proof_root(), frame(&[3, 4]).proof_root());
        assert_eq!(Frame::default().proof_root(), None);
    }

    #[test]
    fn empty_target_hashes_as_sender() {
        let sender = Address::repeat_byte(1);
        let empty = Frame::default();
        let explicit = |target: Address| Frame { target: target.into(), ..Default::default() };
        assert_eq!(empty.tree_root(sender), explicit(sender).tree_root(sender));
        assert_ne!(empty.tree_root(sender), explicit(Address::ZERO).tree_root(sender));
    }

    #[test]
    fn excess_topics_do_not_panic_or_collide() {
        let topic = b256!("1111111111111111111111111111111111111111111111111111111111111111");
        assert_ne!(topics_root(&[topic; 5]), topics_root(&[topic; 4]));
    }
}
