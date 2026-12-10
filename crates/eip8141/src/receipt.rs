use alloc::vec::Vec;

use alloy_primitives::{Address, B256, Bytes, Log, bytes::BufMut};

use crate::{
    Eip8141Error, MAX_FRAMES, MAX_TOPICS_PER_LOG,
    ssz::{self, ContainerDecoder, OFFSET_LENGTH, Ssz},
};

/// EIP-8141 top-level frame status code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "borsh", derive(borsh::BorshSerialize, borsh::BorshDeserialize))]
#[cfg_attr(feature = "borsh", borsh(use_discriminant = true))]
pub enum FrameStatus {
    /// Frame reverted or otherwise failed.
    #[default]
    Failure = 0x00,
    /// Frame completed successfully.
    Success = 0x01,
    /// Frame was skipped because an atomic batch failed.
    SkippedAtomicBatch = 0x02,
}

impl FrameStatus {
    /// Returns true if this is [`Self::Failure`].
    pub const fn is_failure(self) -> bool {
        matches!(self, Self::Failure)
    }

    /// Returns true if this is [`Self::Success`].
    pub const fn is_success(self) -> bool {
        matches!(self, Self::Success)
    }

    /// Returns true if this is [`Self::SkippedAtomicBatch`].
    pub const fn is_skipped_atomic_batch(self) -> bool {
        matches!(self, Self::SkippedAtomicBatch)
    }

    /// Attempts to convert a raw status byte into a [`FrameStatus`].
    pub const fn try_from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Failure),
            0x01 => Some(Self::Success),
            0x02 => Some(Self::SkippedAtomicBatch),
            _ => None,
        }
    }
}

impl_u8_discriminant!(FrameStatus, InvalidStatus);

/// Gas used by a frame, reported independently for each gas dimension.
///
/// Spec: `FrameGasAmounts` in `BasicFrameReceipt`, <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L355-L358>.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
#[cfg_attr(feature = "borsh", derive(borsh::BorshSerialize, borsh::BorshDeserialize))]
pub struct FrameGasUsed {
    /// Execution gas used by the frame, before transaction-level refunds.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_utils::quantity"))]
    pub execution: u64,
    /// State gas attributed to the frame after refills and rollbacks.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_utils::quantity"))]
    pub state: u64,
}

impl_gas_amounts_ssz!(FrameGasUsed);

/// Receipt information for a single frame.
///
/// SSZ encodes it as the `BasicFrameReceipt` option of the `FrameReceipt` union.
///
/// The `serde` representation mirrors the consensus encoding and nests `gasUsed` as an object
/// with `execution` and `state` fields. It is not the JSON-RPC receipt shape.
///
/// Spec: <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L355-L363>.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
#[cfg_attr(feature = "borsh", derive(borsh::BorshSerialize, borsh::BorshDeserialize))]
pub struct FrameReceipt<Log = alloy_primitives::Log> {
    /// Top-level frame status code.
    pub status: FrameStatus,
    /// Gas used by this frame in the execution and state dimensions.
    pub gas_used: FrameGasUsed,
    /// Logs emitted by this frame.
    pub logs: Vec<Log>,
}

/// EIP-8141 receipt payload.
///
/// SSZ encodes it as the `FrameTransactionReceipt` option of the `Receipt` union.
///
/// Spec: <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L365-L376>.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "camelCase"))]
#[cfg_attr(feature = "borsh", derive(borsh::BorshSerialize, borsh::BorshDeserialize))]
pub struct FrameReceiptPayload<Log = alloy_primitives::Log> {
    /// Cumulative gas used by the block after this transaction.
    #[cfg_attr(feature = "serde", serde(with = "crate::serde_utils::quantity"))]
    pub cumulative_gas_used: u64,
    /// Account that paid the transaction fee.
    pub payer: Address,
    /// Per-frame receipt entries.
    pub frame_receipts: Vec<FrameReceipt<Log>>,
}

impl<Log> FrameReceiptPayload<Log> {
    /// Maps the log type in every frame receipt.
    pub fn map_logs<U>(self, mut f: impl FnMut(Log) -> U) -> FrameReceiptPayload<U> {
        FrameReceiptPayload {
            cumulative_gas_used: self.cumulative_gas_used,
            payer: self.payer,
            frame_receipts: self
                .frame_receipts
                .into_iter()
                .map(|receipt| FrameReceipt {
                    status: receipt.status,
                    gas_used: receipt.gas_used,
                    logs: receipt.logs.into_iter().map(&mut f).collect(),
                })
                .collect(),
        }
    }
}

// Byte length of the fixed-size part of a `BasicFrameReceipt`.
const BASIC_FRAME_RECEIPT_FIXED_LENGTH: usize = 1 + FrameGasUsed::SSZ_LENGTH + OFFSET_LENGTH;

impl<L: Ssz> Ssz for FrameReceipt<L> {
    fn ssz_len(&self) -> usize {
        1 + BASIC_FRAME_RECEIPT_FIXED_LENGTH + ssz::list_len(&self.logs)
    }

    fn ssz_encode(&self, out: &mut dyn BufMut) {
        out.put_u8(ssz::UNION_SELECTOR);
        out.put_u8(self.status.into());
        self.gas_used.ssz_encode(out);
        ssz::put_offset(BASIC_FRAME_RECEIPT_FIXED_LENGTH, out);
        ssz::encode_list(&self.logs, out);
    }

    fn ssz_decode(bytes: &[u8]) -> Result<Self, Eip8141Error> {
        let mut decoder = ContainerDecoder::new(ssz::decode_union(bytes)?);
        let status = FrameStatus::try_from(decoder.u8()?)?;
        let gas_used = FrameGasUsed::ssz_decode(&decoder.fixed::<{ FrameGasUsed::SSZ_LENGTH }>()?)?;
        decoder.offset()?;
        let [logs] = decoder.finish()?;
        // Every log takes its offset and fixed-size fields, which bounds the count.
        let limit = logs.len() / (OFFSET_LENGTH + LOG_FIXED_LENGTH);
        Ok(Self { status, gas_used, logs: ssz::decode_list(logs, limit)? })
    }

    fn tree_root(&self) -> B256 {
        ssz::union_root(ssz::progressive_container_root([
            ssz::u64_root(u8::from(self.status).into()),
            self.gas_used.tree_root(),
            ssz::list_root(&self.logs),
        ]))
    }
}

// Byte length of the fixed-size part of a `FrameTransactionReceipt`.
const FRAME_TX_RECEIPT_FIXED_LENGTH: usize = 8 + Address::len_bytes() + OFFSET_LENGTH;

impl<L: Ssz> Ssz for FrameReceiptPayload<L> {
    fn ssz_len(&self) -> usize {
        1 + FRAME_TX_RECEIPT_FIXED_LENGTH + ssz::list_len(&self.frame_receipts)
    }

    fn ssz_encode(&self, out: &mut dyn BufMut) {
        out.put_u8(ssz::UNION_SELECTOR);
        out.put_u64_le(self.cumulative_gas_used);
        out.put_slice(self.payer.as_slice());
        ssz::put_offset(FRAME_TX_RECEIPT_FIXED_LENGTH, out);
        ssz::encode_list(&self.frame_receipts, out);
    }

    fn ssz_decode(bytes: &[u8]) -> Result<Self, Eip8141Error> {
        let mut decoder = ContainerDecoder::new(ssz::decode_union(bytes)?);
        let cumulative_gas_used = decoder.u64()?;
        let payer = decoder.address()?;
        decoder.offset()?;
        let [frame_receipts] = decoder.finish()?;
        let frame_receipts = ssz::decode_list(frame_receipts, MAX_FRAMES)?;
        Ok(Self { cumulative_gas_used, payer, frame_receipts })
    }

    fn tree_root(&self) -> B256 {
        ssz::union_root(ssz::progressive_container_root([
            ssz::u64_root(self.cumulative_gas_used),
            ssz::address_root(self.payer),
            ssz::list_root(&self.frame_receipts),
        ]))
    }
}

// Byte length of the fixed-size part of a `Log`.
const LOG_FIXED_LENGTH: usize = Address::len_bytes() + 2 * OFFSET_LENGTH;

// Spec: <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L350-L353>.
impl Ssz for Log {
    fn ssz_len(&self) -> usize {
        LOG_FIXED_LENGTH + self.topics().len() * 32 + self.data.data.len()
    }

    fn ssz_encode(&self, out: &mut dyn BufMut) {
        let topics_len = self.topics().len() * 32;
        out.put_slice(self.address.as_slice());
        ssz::put_offset(LOG_FIXED_LENGTH, out);
        ssz::put_offset(LOG_FIXED_LENGTH + topics_len, out);
        for topic in self.topics() {
            out.put_slice(topic.as_slice());
        }
        out.put_slice(&self.data.data);
    }

    fn ssz_decode(bytes: &[u8]) -> Result<Self, Eip8141Error> {
        let mut decoder = ContainerDecoder::new(bytes);
        let address = decoder.address()?;
        decoder.offset()?;
        decoder.offset()?;
        let [topics, data] = decoder.finish()?;
        if topics.len() > MAX_TOPICS_PER_LOG * 32 {
            return Err(Eip8141Error::InvalidSsz("log has more than four topics"));
        }
        let topics = ssz::decode_chunks(topics)?.map(B256::new).collect();
        Ok(Self::new_unchecked(address, topics, Bytes::copy_from_slice(data)))
    }

    fn tree_root(&self) -> B256 {
        ssz::container_root([
            ssz::address_root(self.address),
            ssz::topics_root(self.topics()),
            self.data.data.tree_root(),
        ])
    }
}
