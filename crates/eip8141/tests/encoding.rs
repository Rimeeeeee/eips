//! SSZ fixtures and validation regressions for frame transaction types.

use alloy_eip8141::{ssz::Ssz, *};
use alloy_primitives::{Address, B256, Bytes, Log, U256, b256, hex};

fn roundtrip<T: Ssz + PartialEq + core::fmt::Debug>(value: T) -> Vec<u8> {
    let mut encoded = Vec::new();
    value.ssz_encode(&mut encoded);
    assert_eq!(encoded.len(), value.ssz_len());
    assert_eq!(T::ssz_decode(&encoded).unwrap(), value);
    encoded
}

const fn topic(value: u8) -> B256 {
    B256::with_last_byte(value)
}

#[test]
fn spec_receipt_root() {
    // `test_receipts` of the EIP-8141 assets at ethereum/EIPs#12845 f3d69cf.
    let log = Log::new_unchecked(
        Address::repeat_byte(0x22),
        vec![topic(1), topic(2)],
        Bytes::from_static(&hex!("0080ff")),
    );
    let frame_receipt = |status, execution, state, logs| FrameReceipt {
        status,
        gas_used: FrameGasUsed { execution, state },
        logs,
    };
    let receipt = FrameReceiptPayload {
        cumulative_gas_used: 121_000,
        payer: Address::repeat_byte(0x11),
        frame_receipts: vec![
            frame_receipt(FrameStatus::Success, 8_000, 0, vec![]),
            frame_receipt(FrameStatus::Success, 41_000, 32_000, vec![log.clone(), log]),
            frame_receipt(FrameStatus::Failure, 30_000, 0, vec![]),
            frame_receipt(FrameStatus::SkippedAtomicBatch, 0, 0, vec![]),
        ],
    };
    roundtrip(receipt.clone());
    assert_eq!(
        receipt.tree_root(),
        b256!("3f3e7983830488e65ac01775115047df92b1d644a089de428c2235f4124ea779")
    );
}

#[test]
fn frame_fixture() {
    let expected = [&[ssz::UNION_SELECTOR, 0, 0][..], &[0; 68], &[74, 0, 0, 0]].concat();
    assert_eq!(roundtrip(Frame::default()), expected);
    roundtrip(Frame::new(
        FrameMode::Sender,
        ATOMIC_BATCH_FLAG,
        Address::repeat_byte(0x11),
        FrameLimits { execution: u64::MAX, state: 1 },
        U256::MAX,
        Bytes::from(vec![0xa5; 100]),
    ));
}

#[test]
fn fee_budget_precedes_priority_fee() {
    let fees = TransactionFees { max_fee: U256::from(1), max_priority_fee_per_gas: U256::from(2) };
    let encoded = roundtrip(fees);
    assert_eq!((encoded[0], encoded[32]), (1, 2));
}

#[test]
fn malformed_encodings_are_rejected() {
    let frame = roundtrip(Frame::default());
    for (index, byte, error) in [
        (0, 2, Eip8141Error::InvalidSsz("invalid union selector")),
        (1, 4, Eip8141Error::InvalidMode(4)),
        (71, 75, Eip8141Error::InvalidSsz("invalid offset")),
    ] {
        let mut malformed = frame.clone();
        malformed[index] = byte;
        assert_eq!(Frame::ssz_decode(&malformed), Err(error));
    }
    assert_eq!(
        Frame::ssz_decode(&frame[..frame.len() - 1]),
        Err(Eip8141Error::InvalidSsz("container ends inside a fixed-size field"))
    );

    let mut receipt = roundtrip(FrameReceipt::<Log>::default());
    receipt[1] = 3;
    assert_eq!(FrameReceipt::<Log>::ssz_decode(&receipt), Err(Eip8141Error::InvalidStatus(3)));

    assert_eq!(
        TransactionFees::ssz_decode(&[0; 65]),
        Err(Eip8141Error::InvalidSsz("container has trailing bytes"))
    );

    let five_topics = Log::new_unchecked(Address::ZERO, (1..=5).map(topic).collect(), Bytes::new());
    let mut encoded = Vec::new();
    five_topics.ssz_encode(&mut encoded);
    assert_eq!(
        Log::ssz_decode(&encoded),
        Err(Eip8141Error::InvalidSsz("log has more than four topics"))
    );
}

#[test]
fn invalid_discriminants() {
    assert_eq!(FrameMode::try_from(4), Err(Eip8141Error::InvalidMode(4)));
    assert_eq!(FrameMode::try_from(3), Ok(FrameMode::Proof));
    assert_eq!(FrameStatus::try_from(3), Err(Eip8141Error::InvalidStatus(3)));
    assert_eq!(ApprovalScope::try_from(4), Err(Eip8141Error::InvalidScope(4)));
    for flags in 0..=u8::MAX {
        let frame = Frame { flags, ..Default::default() };
        assert_eq!(u8::from(frame.allowed_scope()), flags & APPROVE_SCOPE_MASK);
        assert_eq!(frame.is_atomic_batch(), flags & ATOMIC_BATCH_FLAG != 0);
        assert_eq!(frame.has_reserved_flags(), flags >= 8);
    }
}

#[test]
fn zero_target_resolves_to_the_sender() {
    let sender = Address::repeat_byte(1);
    let mut frame = Frame::default();
    assert_eq!(frame.target_address(), None);
    assert_eq!(frame.resolved_target(sender), sender);
    frame.target = Address::repeat_byte(2);
    assert_eq!(frame.resolved_target(sender), Address::repeat_byte(2));
}

#[cfg(feature = "borsh")]
#[test]
fn typed_fields_roundtrip_borsh() {
    for target in [Address::ZERO, Address::repeat_byte(1)] {
        let frame = Frame { target, ..Default::default() };
        assert_eq!(borsh::from_slice::<Frame>(&borsh::to_vec(&frame).unwrap()).unwrap(), frame);
    }
}
