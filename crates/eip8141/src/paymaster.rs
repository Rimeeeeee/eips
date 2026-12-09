//! Canonical paymaster runtimes from EIP-8141 at `d44d2fd4`.
//!
//! The Solidity and Yul sources in `assets/eip-8141` are compiled with solc 0.8.30,
//! optimizer enabled with 200 runs, Cancun target, and no CBOR metadata. Only the
//! embedded helper and verifier addresses vary between instances.

use crate::SECP256K1_VERIFIER;
use alloy_primitives::{Address, B256, Bytes, U256, hex};

/// Storage slot holding the canonical paymaster's owner.
pub const CANONICAL_PAYMASTER_OWNER_SLOT: U256 = U256::ZERO;
/// Storage slot holding the amount reserved for a delayed withdrawal.
pub const CANONICAL_PAYMASTER_WITHDRAWAL_AMOUNT_SLOT: U256 = U256::from_limbs([2, 0, 0, 0]);
/// Storage slot holding the delayed withdrawal's activation time.
pub const CANONICAL_PAYMASTER_WITHDRAWAL_READY_AT_SLOT: U256 = U256::from_limbs([3, 0, 0, 0]);

const PAYMASTER: &[u8] = &hex!(
    "608060405260043610610087575f3560e01c80639d060f01116100575780639d060f011461020e578063a44fbc9114610223578063b21ab01f14610256578063da95ebf714610275578063fa45aa0014610294575f5ffd5b80630ebb172a146101685780632c5b1066146101905780634e969475146101a55780638da5cb5b146101f0575f5ffd5b3661016457341561009457005b5f8054604080516001600160a01b0392831660208201527f000000000000000000000000000000000000000000000000000000000000000083168183015281518082038301815260609091019182905283927f0000000000000000000000000000000000000000000000000000000000000000169161011391906104ca565b5f60405180830381855af49150503d805f811461014b576040519150601f19603f3d011682016040523d82523d5f602084013e610150565b606091505b50915091508161016257805160208201fd5b005b5f5ffd5b348015610173575f5ffd5b5061017d61a8c081565b6040519081526020015b60405180910390f35b34801561019b575f5ffd5b5061017d60025481565b3480156101b0575f5ffd5b506101d87f000000000000000000000000000000000000000000000000000000000000000081565b6040516001600160a01b039091168152602001610187565b3480156101fb575f5ffd5b505f546101d8906001600160a01b031681565b348015610219575f5ffd5b5061017d60035481565b34801561022e575f5ffd5b506101d87f000000000000000000000000000000000000000000000000000000000000000081565b348015610261575f5ffd5b506001546101d8906001600160a01b031681565b348015610280575f5ffd5b5061016261028f3660046104e0565b6102a8565b34801561029f575f5ffd5b50610162610378565b5f546001600160a01b031633146102d2576040516330cd747160e01b815260040160405180910390fd5b6001600160a01b0382166102f95760405163d92e233d60e01b815260040160405180910390fd5b600180546001600160a01b0319166001600160a01b038416179055600281905561032561a8c042610515565b60038190556040516001600160a01b038416917f24b91f4f47caf44230a57777a9be744924e82bf666f2d5702faf97df35e60f9f9161036c91858252602082015260400190565b60405180910390a25050565b5f546001600160a01b031633146103a2576040516330cd747160e01b815260040160405180910390fd5b6001546002546003546001600160a01b03909216915f8190036103d857604051639121b84f60e01b815260040160405180910390fd5b804210156103f957604051630f2ca6e760e01b815260040160405180910390fd5b600180546001600160a01b03191690555f600281905560038190556040516001600160a01b0385169084908381818185875af1925050503d805f811461045a576040519150601f19603f3d011682016040523d82523d5f602084013e61045f565b606091505b5050905080610481576040516312171d8360e31b815260040160405180910390fd5b836001600160a01b03167f1131c2afe9ce72c59360d085f89bfdd088fcf4a3c93eec6cc5ff42f5d6b0801f846040516104bc91815260200190565b60405180910390a250505050565b5f82518060208501845e5f920191825250919050565b5f5f604083850312156104f1575f5ffd5b82356001600160a01b0381168114610507575f5ffd5b946020939093013593505050565b8082018082111561053457634e487b7160e01b5f52601160045260245ffd5b9291505056"
);
const PAY: &[u8] = &hex!(
    "7f00000000000000000000000000000000000000000000000000000000000000003014605157604036036051576008b05f35602035b415604257600160006000aa005b6309bde33960e01b5f5260045ffd5b5f80fd"
);

/// Returns the helper embedded in an exact canonical paymaster runtime.
pub fn canonical_paymaster_helper(code: &[u8]) -> Option<Address> {
    if code.len() != PAYMASTER.len() {
        return None;
    }
    let helper = Address::from_word(B256::from_slice(&code[232..264]));
    (!helper.is_zero() && matches_runtime(code, PAYMASTER, &paymaster_immutables(helper)))
        .then_some(helper)
}

/// Checks the canonical pay helper, including its embedded deployment address.
pub fn is_canonical_paymaster_pay(code: &[u8], address: Address) -> bool {
    !address.is_zero() && matches_runtime(code, PAY, &[(1, address.into_word())])
}

/// Encodes a canonical paymaster runtime for genesis allocations or deployment tooling.
pub fn canonical_paymaster_runtime(helper: Address) -> Bytes {
    let mut code = PAYMASTER.to_vec();
    for (offset, value) in paymaster_immutables(helper) {
        code[offset..offset + 32].copy_from_slice(value.as_slice());
    }
    code.into()
}

/// Encodes the canonical pay helper runtime at its deployment address.
pub fn canonical_paymaster_pay_runtime(address: Address) -> Bytes {
    let mut code = PAY.to_vec();
    code[1..33].copy_from_slice(address.into_word().as_slice());
    code.into()
}

fn paymaster_immutables(helper: Address) -> [(usize, B256); 4] {
    [
        (173, SECP256K1_VERIFIER.into_word()),
        (232, helper.into_word()),
        (438, SECP256K1_VERIFIER.into_word()),
        (564, helper.into_word()),
    ]
}

fn matches_runtime(code: &[u8], template: &[u8], immutables: &[(usize, B256)]) -> bool {
    if code.len() != template.len() {
        return false;
    }
    let mut start = 0;
    for &(offset, value) in immutables {
        if code[start..offset] != template[start..offset] || code[offset..offset + 32] != value[..]
        {
            return false;
        }
        start = offset + 32;
    }
    code[start..] == template[start..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_runtime_matching_checks_every_byte_and_immutable() {
        let helper = Address::with_last_byte(0x42);
        let code = canonical_paymaster_runtime(helper);
        assert_eq!(canonical_paymaster_helper(&code), Some(helper));
        assert_eq!(canonical_paymaster_helper(&code[..code.len() - 1]), None);
        assert_eq!(canonical_paymaster_helper(&canonical_paymaster_runtime(Address::ZERO)), None);
        for offset in 0..code.len() {
            let mut changed = code.to_vec();
            changed[offset] ^= 1;
            assert_eq!(canonical_paymaster_helper(&changed), None, "byte {offset}");
        }
        let code = canonical_paymaster_pay_runtime(helper);
        assert!(is_canonical_paymaster_pay(&code, helper));
        assert!(!is_canonical_paymaster_pay(&code, Address::ZERO));
        assert!(!is_canonical_paymaster_pay(&code, Address::with_last_byte(0x43)));
        for offset in 0..code.len() {
            let mut changed = code.to_vec();
            changed[offset] ^= 1;
            assert!(!is_canonical_paymaster_pay(&changed, helper), "byte {offset}");
        }
    }
}
