//! Generated round trips for EIP-8141 SSZ and serde representations.

use alloy_eip8141::{ssz::Ssz, *};
use alloy_primitives::{Address, B256, Bytes, Log, U256};
use proptest::prelude::*;

fn gas() -> impl Strategy<Value = u64> {
    prop_oneof![Just(0), Just(1), Just(u64::MAX), any::<u64>()]
}

fn value() -> impl Strategy<Value = U256> {
    prop_oneof![
        Just(U256::ZERO),
        Just(U256::MAX),
        any::<[u8; 32]>().prop_map(|bytes| U256::from_be_slice(&bytes)),
    ]
}

fn address() -> impl Strategy<Value = Address> {
    prop_oneof![Just(Address::ZERO), any::<[u8; 20]>().prop_map(Address::from),]
}

fn bytes() -> impl Strategy<Value = Bytes> {
    prop::collection::vec(any::<u8>(), 0..260).prop_map(Bytes::from)
}

fn frame() -> impl Strategy<Value = Frame> {
    (0u8..4, any::<u8>(), address(), gas(), gas(), value(), bytes()).prop_map(
        |(mode, flags, target, execution, state, value, data)| {
            Frame::new(
                FrameMode::try_from(mode).unwrap(),
                flags,
                target,
                FrameLimits { execution, state },
                value,
                data,
            )
        },
    )
}

fn fees() -> impl Strategy<Value = TransactionFees> {
    (value(), value()).prop_map(|(max_priority_fee_per_gas, max_fee)| TransactionFees {
        max_priority_fee_per_gas,
        max_fee,
    })
}

fn log() -> impl Strategy<Value = Log> {
    (address(), prop::collection::vec(any::<[u8; 32]>(), 0..=4), bytes()).prop_map(
        |(address, topics, data)| {
            Log::new_unchecked(address, topics.into_iter().map(B256::from).collect(), data)
        },
    )
}

fn receipt() -> impl Strategy<Value = FrameReceipt> {
    (0u8..3, gas(), gas(), prop::collection::vec(log(), 0..5)).prop_map(
        |(status, execution, state, logs)| FrameReceipt {
            status: FrameStatus::try_from(status).unwrap(),
            gas_used: FrameGasUsed { execution, state },
            logs,
        },
    )
}

fn receipt_payload() -> impl Strategy<Value = FrameReceiptPayload> {
    (gas(), address(), prop::collection::vec(receipt(), 0..5)).prop_map(
        |(cumulative_gas_used, payer, frame_receipts)| FrameReceiptPayload {
            cumulative_gas_used,
            payer,
            frame_receipts,
        },
    )
}

fn assert_ssz_roundtrip<T: Ssz + PartialEq + core::fmt::Debug>(value: T) {
    let mut encoded = Vec::new();
    value.ssz_encode(&mut encoded);
    assert_eq!(encoded.len(), value.ssz_len());
    assert_eq!(T::ssz_decode(&encoded).unwrap(), value);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn frames_and_fees_roundtrip_ssz(frame in frame(), fees in fees()) {
        assert_ssz_roundtrip(frame);
        assert_ssz_roundtrip(fees);
    }

    #[test]
    fn receipts_roundtrip_ssz(payload in receipt_payload()) {
        assert_ssz_roundtrip(payload);
    }

    #[test]
    fn decoding_accepts_only_canonical_encodings(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
        if let Ok(frame) = Frame::ssz_decode(&bytes) {
            let mut encoded = Vec::new();
            frame.ssz_encode(&mut encoded);
            prop_assert_eq!(&encoded, &bytes);
        }
        if let Ok(receipt) = FrameReceiptPayload::<Log>::ssz_decode(&bytes) {
            let mut encoded = Vec::new();
            receipt.ssz_encode(&mut encoded);
            prop_assert_eq!(&encoded, &bytes);
        }
    }
}

#[cfg(feature = "serde")]
fn assert_serde_roundtrip<
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + core::fmt::Debug,
>(
    value: T,
) {
    let json = serde_json::to_string(&value).unwrap();
    assert_eq!(serde_json::from_str::<T>(&json).unwrap(), value);
    let binary = bincode::serialize(&value).unwrap();
    assert_eq!(bincode::deserialize::<T>(&binary).unwrap(), value);
}

#[cfg(feature = "serde")]
proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn frames_and_fees_roundtrip_serde(frame in frame(), fees in fees()) {
        assert_serde_roundtrip(frame);
        assert_serde_roundtrip(fees);
    }

    #[test]
    fn receipts_roundtrip_serde(payload in receipt_payload()) {
        assert_serde_roundtrip(payload);
    }
}
