//! Serde helpers following Alloy's quantity and byte-string conventions.

use alloy_primitives::{U8, U64};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub(crate) mod quantity {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        U64::from(*value).serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        U64::deserialize(deserializer).map(|value| value.to())
    }
}

pub(crate) mod quantity_u8 {
    use super::*;

    pub(crate) fn serialize<S: Serializer>(value: &u8, serializer: S) -> Result<S::Ok, S::Error> {
        U8::from(*value).serialize(serializer)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u8, D::Error> {
        U8::deserialize(deserializer).map(|value| value.to())
    }
}
