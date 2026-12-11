/// Implements the conversions shared by EIP-8141 `u8` discriminants.
///
/// Every discriminant gets `From<Self> for u8`, `TryFrom<u8>`, and quantity serde.
macro_rules! impl_u8_discriminant {
    ($ty:ty, $error:ident) => {
        impl From<$ty> for u8 {
            fn from(value: $ty) -> Self {
                value as Self
            }
        }

        impl TryFrom<u8> for $ty {
            type Error = crate::Eip8141Error;

            fn try_from(value: u8) -> Result<Self, Self::Error> {
                Self::try_from_u8(value).ok_or(crate::Eip8141Error::$error(value))
            }
        }

        #[cfg(feature = "serde")]
        impl serde::Serialize for $ty {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                crate::serde_utils::quantity_u8::serialize(&u8::from(*self), serializer)
            }
        }

        #[cfg(feature = "serde")]
        impl<'de> serde::Deserialize<'de> for $ty {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = crate::serde_utils::quantity_u8::deserialize(deserializer)?;
                Self::try_from(value).map_err(serde::de::Error::custom)
            }
        }
    };
}

/// Implements [`Ssz`](crate::ssz::Ssz) for a pair of execution and state gas amounts, the SSZ
/// `FrameGasAmounts`.
macro_rules! impl_gas_amounts_ssz {
    ($ty:ty) => {
        impl $ty {
            /// Byte length of the SSZ encoding.
            pub(crate) const SSZ_LENGTH: usize = 16;
        }

        impl crate::ssz::Ssz for $ty {
            fn ssz_len(&self) -> usize {
                Self::SSZ_LENGTH
            }

            fn ssz_encode(&self, out: &mut dyn alloy_primitives::bytes::BufMut) {
                out.put_u64_le(self.execution);
                out.put_u64_le(self.state);
            }

            fn ssz_decode(bytes: &[u8]) -> Result<Self, crate::Eip8141Error> {
                let mut decoder = crate::ssz::ContainerDecoder::new(bytes);
                let amounts = Self { execution: decoder.u64()?, state: decoder.u64()? };
                decoder.finish::<0>()?;
                Ok(amounts)
            }

            fn tree_root(&self) -> alloy_primitives::B256 {
                crate::ssz::progressive_container_root([
                    crate::ssz::u64_root(self.execution),
                    crate::ssz::u64_root(self.state),
                ])
            }
        }
    };
}
