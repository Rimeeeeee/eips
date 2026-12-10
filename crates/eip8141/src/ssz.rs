//! SSZ encoding and hash tree roots for [EIP-8141] types.
//!
//! Implements the subset of SSZ the frame transaction uses: containers, progressive containers
//! with all fields active ([EIP-7495]), progressive lists ([EIP-7916]) and compatible unions
//! ([EIP-8016]), hashed with SHA-256.
//!
//! [EIP-8141]: https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L75-L126
//! [EIP-7495]: https://eips.ethereum.org/EIPS/eip-7495
//! [EIP-7916]: https://eips.ethereum.org/EIPS/eip-7916
//! [EIP-8016]: https://eips.ethereum.org/EIPS/eip-8016

use alloc::vec::Vec;

use alloy_primitives::{Address, B256, Bytes, U256, bytes::BufMut};
use sha2::{Digest, Sha256};

use crate::{DOMAIN_FRAME_TX, Eip8141Error, MAX_TOPICS_PER_LOG};

/// Byte length of an SSZ offset.
pub const OFFSET_LENGTH: usize = 4;

/// Selector of the only option of every EIP-8141 compatible union.
pub const UNION_SELECTOR: u8 = 0x01;

/// Byte length of a Merkle chunk.
const CHUNK_LENGTH: usize = 32;

/// Most variable-size fields in one EIP-8141 container.
const MAX_VARIABLE_FIELDS: usize = 3;

/// SSZ encoding, decoding and hash tree root of an EIP-8141 type.
pub trait Ssz: Sized {
    /// Returns the length of the SSZ encoding.
    fn ssz_len(&self) -> usize;

    /// Writes the SSZ encoding.
    fn ssz_encode(&self, out: &mut dyn BufMut);

    /// Decodes a value that spans exactly `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`Eip8141Error::InvalidSsz`] for a malformed encoding, or the field error of a
    /// value the type cannot hold.
    fn ssz_decode(bytes: &[u8]) -> Result<Self, Eip8141Error>;

    /// Returns the hash tree root.
    fn tree_root(&self) -> B256;
}

impl Ssz for Bytes {
    fn ssz_len(&self) -> usize {
        self.len()
    }

    fn ssz_encode(&self, out: &mut dyn BufMut) {
        out.put_slice(self);
    }

    fn ssz_decode(bytes: &[u8]) -> Result<Self, Eip8141Error> {
        Ok(Self::copy_from_slice(bytes))
    }

    /// The root of a `ProgressiveByteList`.
    fn tree_root(&self) -> B256 {
        mix_in_length(merkleize_progressive(self), self.len())
    }
}

/// Returns the SSZ signature hash of a frame transaction payload root.
///
/// Spec: <https://github.com/ethereum/EIPs/blob/f3d69cfabc2c65607c8d8dd6847bf38418073f4b/EIPS/eip-8141.md#L382-L391>, with the scheme of [EIP-6493](https://eips.ethereum.org/EIPS/eip-6493).
pub fn signing_hash(payload_root: B256) -> B256 {
    let mut domain = B256::ZERO;
    domain[..DOMAIN_FRAME_TX.len()].copy_from_slice(&DOMAIN_FRAME_TX);
    hash_pair(&payload_root, &domain)
}

/// Returns the root of a container from its field roots.
pub fn container_root<const N: usize>(field_roots: [B256; N]) -> B256 {
    const { assert!(N > 0) };
    merkleize(field_roots.map(|root| root.0).as_flattened(), N.next_power_of_two().ilog2())
}

/// Returns the root of a progressive container from the roots of its fields, all active.
pub fn progressive_container_root<const N: usize>(field_roots: [B256; N]) -> B256 {
    const { assert!(N > 0 && N <= 8) };
    let root = merkleize_progressive(field_roots.map(|root| root.0).as_flattened());
    let mut active_fields = B256::ZERO;
    active_fields[0] = u8::MAX >> (8 - N);
    hash_pair(&root, &active_fields)
}

/// Returns the root of a compatible union holding `root` under [`UNION_SELECTOR`].
pub fn union_root(root: B256) -> B256 {
    hash_pair(&root, &u64_root(UNION_SELECTOR.into()))
}

/// Returns the root of a `ProgressiveList` of 32-byte basic values, given their encoding.
pub fn chunk_list_root(encoded: &[u8]) -> B256 {
    mix_in_length(merkleize_progressive(encoded), encoded.len() / CHUNK_LENGTH)
}

// Returns the root of log topics, a `List[Bytes32, MAX_TOPICS_PER_LOG]`.
//
// Panics on more topics than the limit, which decoding and the EVM both rule out.
pub(crate) fn topics_root(topics: &[B256]) -> B256 {
    assert!(topics.len() <= MAX_TOPICS_PER_LOG, "a log has at most four topics");
    let mut chunks = [[0; CHUNK_LENGTH]; MAX_TOPICS_PER_LOG];
    for (chunk, topic) in chunks.iter_mut().zip(topics) {
        *chunk = topic.0;
    }
    mix_in_length(merkleize(chunks.as_flattened(), MAX_TOPICS_PER_LOG.ilog2()), topics.len())
}

/// Returns the root of a `ProgressiveList` of variable-size values.
pub fn list_root<T: Ssz>(values: &[T]) -> B256 {
    let roots: Vec<[u8; CHUNK_LENGTH]> = values.iter().map(|value| value.tree_root().0).collect();
    mix_in_length(merkleize_progressive(roots.as_flattened()), values.len())
}

/// Returns the root of a `uint8` or `uint64`.
pub fn u64_root(value: u64) -> B256 {
    let mut root = B256::ZERO;
    root[..8].copy_from_slice(&value.to_le_bytes());
    root
}

/// Returns the root of a `uint256`.
pub const fn u256_root(value: U256) -> B256 {
    B256::new(value.to_le_bytes())
}

/// Returns the root of an `ExecutionAddress`.
pub fn address_root(address: Address) -> B256 {
    let mut root = B256::ZERO;
    root[..Address::len_bytes()].copy_from_slice(address.as_slice());
    root
}

/// Returns the encoded length of a list of variable-size values.
pub fn list_len<T: Ssz>(values: &[T]) -> usize {
    values.iter().map(|value| OFFSET_LENGTH + value.ssz_len()).sum()
}

/// Writes a list of variable-size values.
pub fn encode_list<T: Ssz>(values: &[T], out: &mut dyn BufMut) {
    let mut offset = values.len() * OFFSET_LENGTH;
    for value in values {
        put_offset(offset, out);
        offset += value.ssz_len();
    }
    for value in values {
        value.ssz_encode(out);
    }
}

/// Decodes a list of at most `limit` variable-size values spanning exactly `bytes`.
///
/// # Errors
///
/// Returns [`Eip8141Error::InvalidSsz`] for invalid offsets or more than `limit` values, or the
/// first element error.
pub fn decode_list<T: Ssz>(bytes: &[u8], limit: usize) -> Result<Vec<T>, Eip8141Error> {
    let Some(first) = bytes.get(..OFFSET_LENGTH) else {
        return if bytes.is_empty() { Ok(Vec::new()) } else { Err(invalid_offset()) };
    };
    let first = read_offset(first);
    if first == 0 || !first.is_multiple_of(OFFSET_LENGTH) || first > bytes.len() {
        return Err(invalid_offset());
    }
    let count = first / OFFSET_LENGTH;
    if count > limit {
        return Err(Eip8141Error::InvalidSsz("list exceeds its limit"));
    }
    let mut values = Vec::with_capacity(count);
    let mut start = first;
    for index in 1..=count {
        // The offset table spans `first` bytes, which the input holds.
        let end = if index == count {
            bytes.len()
        } else {
            read_offset(&bytes[index * OFFSET_LENGTH..(index + 1) * OFFSET_LENGTH])
        };
        let element = bytes.get(start..end).ok_or_else(invalid_offset)?;
        values.push(T::ssz_decode(element)?);
        start = end;
    }
    Ok(values)
}

/// Splits the encoding of a list of 32-byte values into its elements.
///
/// # Errors
///
/// Returns [`Eip8141Error::InvalidSsz`] if the length is not a multiple of 32.
pub fn decode_chunks(bytes: &[u8]) -> Result<impl Iterator<Item = [u8; 32]> + '_, Eip8141Error> {
    let (chunks, rest) = bytes.as_chunks::<CHUNK_LENGTH>();
    if !rest.is_empty() {
        return Err(Eip8141Error::InvalidSsz("list length is not a multiple of 32"));
    }
    Ok(chunks.iter().copied())
}

/// Writes an SSZ offset.
///
/// # Panics
///
/// Panics if the offset exceeds `u32::MAX`, which no transaction or receipt can reach.
pub fn put_offset(offset: usize, out: &mut dyn BufMut) {
    out.put_u32_le(u32::try_from(offset).expect("SSZ offsets fit in 32 bits"));
}

/// Returns the bytes of the option a compatible union holds under [`UNION_SELECTOR`].
///
/// # Errors
///
/// Returns [`Eip8141Error::InvalidSsz`] for empty input or another selector.
pub const fn decode_union(bytes: &[u8]) -> Result<&[u8], Eip8141Error> {
    match bytes.split_first() {
        Some((&UNION_SELECTOR, data)) => Ok(data),
        _ => Err(Eip8141Error::InvalidSsz("invalid union selector")),
    }
}

/// Reads the fields of an SSZ container in order.
///
/// Fixed-size fields are read in place. A variable-size field is read as its offset, and
/// [`Self::finish`] returns the bytes of each.
///
/// # Examples
///
/// ```
/// use alloy_eip8141::ssz::ContainerDecoder;
///
/// // A container `{ a: uint64, b: ProgressiveByteList }` with `a = 7` and `b = [1, 2]`.
/// let bytes = [7, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 1, 2];
/// let mut decoder = ContainerDecoder::new(&bytes);
/// assert_eq!(decoder.u64().unwrap(), 7);
/// decoder.offset().unwrap();
/// assert_eq!(decoder.finish().unwrap(), [&[1, 2][..]]);
/// ```
#[derive(Debug)]
pub struct ContainerDecoder<'a> {
    // Bytes of the whole container.
    bytes: &'a [u8],
    // Position of the next fixed-size field.
    position: usize,
    // Offsets read so far.
    offsets: [usize; MAX_VARIABLE_FIELDS],
    // Number of offsets read so far.
    variable_fields: usize,
}

impl<'a> ContainerDecoder<'a> {
    /// Creates a decoder for a container spanning exactly `bytes`.
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0, offsets: [0; MAX_VARIABLE_FIELDS], variable_fields: 0 }
    }

    /// Reads the next `N` fixed-size bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Eip8141Error::InvalidSsz`] if the input ends first.
    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Eip8141Error> {
        let end = self.position + N;
        let field = self
            .bytes
            .get(self.position..end)
            .ok_or(Eip8141Error::InvalidSsz("container ends inside a fixed-size field"))?;
        self.position = end;
        Ok(field.try_into().expect("the slice has N bytes"))
    }

    /// Reads a `uint8`.
    ///
    /// # Errors
    ///
    /// Returns [`Eip8141Error::InvalidSsz`] if the input ends first.
    pub fn u8(&mut self) -> Result<u8, Eip8141Error> {
        self.fixed::<1>().map(|[byte]| byte)
    }

    /// Reads a `uint64`.
    ///
    /// # Errors
    ///
    /// Returns [`Eip8141Error::InvalidSsz`] if the input ends first.
    pub fn u64(&mut self) -> Result<u64, Eip8141Error> {
        self.fixed().map(u64::from_le_bytes)
    }

    /// Reads a `uint256`.
    ///
    /// # Errors
    ///
    /// Returns [`Eip8141Error::InvalidSsz`] if the input ends first.
    pub fn u256(&mut self) -> Result<U256, Eip8141Error> {
        self.fixed::<32>().map(U256::from_le_bytes)
    }

    /// Reads an `ExecutionAddress`.
    ///
    /// # Errors
    ///
    /// Returns [`Eip8141Error::InvalidSsz`] if the input ends first.
    pub fn address(&mut self) -> Result<Address, Eip8141Error> {
        self.fixed().map(Address::new)
    }

    /// Reads the offset of the next variable-size field.
    ///
    /// # Errors
    ///
    /// Returns [`Eip8141Error::InvalidSsz`] if the input ends first.
    ///
    /// # Panics
    ///
    /// Panics if a container has more variable-size fields than any EIP-8141 container.
    pub fn offset(&mut self) -> Result<(), Eip8141Error> {
        let offset = read_offset(&self.fixed::<OFFSET_LENGTH>()?);
        self.offsets[self.variable_fields] = offset;
        self.variable_fields += 1;
        Ok(())
    }

    /// Validates the offsets and returns the bytes of each variable-size field.
    ///
    /// # Errors
    ///
    /// Returns [`Eip8141Error::InvalidSsz`] if the first offset does not follow the fixed-size
    /// fields, if the offsets decrease or exceed the input, or if a container without
    /// variable-size fields has trailing bytes.
    ///
    /// # Panics
    ///
    /// Panics if `N` differs from the number of offsets read.
    pub fn finish<const N: usize>(self) -> Result<[&'a [u8]; N], Eip8141Error> {
        assert_eq!(N, self.variable_fields, "every variable-size field is read");
        if N == 0 {
            return if self.position == self.bytes.len() {
                Ok([&[]; N])
            } else {
                Err(Eip8141Error::InvalidSsz("container has trailing bytes"))
            };
        }
        if self.offsets[0] != self.position {
            return Err(invalid_offset());
        }
        let mut fields = [&[][..]; N];
        for (index, field) in fields.iter_mut().enumerate() {
            let end = if index + 1 < N { self.offsets[index + 1] } else { self.bytes.len() };
            *field = self.bytes.get(self.offsets[index]..end).ok_or_else(invalid_offset)?;
        }
        Ok(fields)
    }
}

// Reads a little-endian offset from four bytes.
fn read_offset(bytes: &[u8]) -> usize {
    u32::from_le_bytes(bytes.try_into().expect("offsets are four bytes")) as usize
}

// Error for an offset out of order or out of bounds.
const fn invalid_offset() -> Eip8141Error {
    Eip8141Error::InvalidSsz("invalid offset")
}

// Mixes the length of a list into its root.
fn mix_in_length(root: B256, length: usize) -> B256 {
    hash_pair(&root, &u64_root(length as u64))
}

// Returns the root of chunks packed in `bytes`, spread over subtrees of 1, 4, 16, ... chunks.
fn merkleize_progressive(bytes: &[u8]) -> B256 {
    // Merkleizes the subtree of `2^depth` chunks, then the rest with four times the capacity.
    fn subtrees(bytes: &[u8], depth: u32) -> B256 {
        if bytes.is_empty() {
            return B256::ZERO;
        }
        let (subtree, rest) = bytes.split_at(bytes.len().min(capacity(depth)));
        hash_pair(&merkleize(subtree, depth), &subtrees(rest, depth + 2))
    }
    subtrees(bytes, 0)
}

// Returns the root of a binary tree of `2^depth` chunks, with `bytes` zero-padded to fill it.
fn merkleize(bytes: &[u8], depth: u32) -> B256 {
    if bytes.is_empty() {
        return zero_root(depth);
    }
    if depth == 0 {
        let mut chunk = B256::ZERO;
        chunk[..bytes.len()].copy_from_slice(bytes);
        return chunk;
    }
    let (left, right) = bytes.split_at(bytes.len().min(capacity(depth - 1)));
    hash_pair(&merkleize(left, depth - 1), &merkleize(right, depth - 1))
}

// Returns the byte capacity of `2^depth` chunks, saturating where it exceeds `usize`.
fn capacity(depth: u32) -> usize {
    1usize
        .checked_shl(depth)
        .and_then(|chunks| chunks.checked_mul(CHUNK_LENGTH))
        .unwrap_or(usize::MAX)
}

// Returns the root of a binary tree of `2^depth` zero chunks.
fn zero_root(depth: u32) -> B256 {
    (0..depth).fold(B256::ZERO, |root, _| hash_pair(&root, &root))
}

// Returns the SHA-256 hash of two concatenated chunks.
fn hash_pair(left: &B256, right: &B256) -> B256 {
    B256::new(Sha256::new().chain_update(left).chain_update(right).finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progressive_tree_layout() {
        let chunk = |byte| B256::repeat_byte(byte);
        assert_eq!(merkleize_progressive(&[]), B256::ZERO);
        assert_eq!(merkleize_progressive(chunk(1).as_slice()), hash_pair(&chunk(1), &B256::ZERO));

        // Chunk 0 forms the first subtree, chunks 1 to 4 the second, zero-padded.
        let chunks: Vec<[u8; 32]> = (1..=3).map(|byte| chunk(byte).0).collect();
        let second = hash_pair(&hash_pair(&chunk(2), &chunk(3)), &zero_root(1));
        assert_eq!(
            merkleize_progressive(chunks.as_flattened()),
            hash_pair(&chunk(1), &hash_pair(&second, &B256::ZERO))
        );
    }

    #[test]
    fn container_decoder_rejects_bad_offsets() {
        // A container `{ a: uint8, b: ProgressiveByteList }` whose offset must be 5.
        for (bytes, error) in [
            (&[1, 4, 0, 0, 0][..], invalid_offset()),
            (&[1, 6, 0, 0, 0][..], invalid_offset()),
            (
                &[1, 5, 0, 0][..],
                Eip8141Error::InvalidSsz("container ends inside a fixed-size field"),
            ),
        ] {
            let mut decoder = ContainerDecoder::new(bytes);
            decoder.u8().unwrap();
            let result = decoder.offset().and_then(|()| decoder.finish::<1>().map(|_| ()));
            assert_eq!(result, Err(error));
        }

        let mut decoder = ContainerDecoder::new(&[1, 2]);
        decoder.u8().unwrap();
        assert_eq!(
            decoder.finish::<0>(),
            Err(Eip8141Error::InvalidSsz("container has trailing bytes"))
        );
    }

    #[test]
    fn list_decoding_rejects_bad_offsets() {
        assert_eq!(decode_list::<Bytes>(&[], 0), Ok(Vec::new()));
        for bytes in
            [&[0, 0, 0, 0][..], &[3, 0, 0, 0], &[8, 0, 0, 0], &[8, 0, 0, 0, 7, 0, 0, 0], &[1]]
        {
            assert_eq!(decode_list::<Bytes>(bytes, 2), Err(invalid_offset()));
        }
        let encoded = [8, 0, 0, 0, 9, 0, 0, 0, 1, 2, 3];
        assert_eq!(
            decode_list::<Bytes>(&encoded, 2),
            Ok(vec![Bytes::from_static(&[1]), Bytes::from_static(&[2, 3])])
        );
        assert_eq!(
            decode_list::<Bytes>(&encoded, 1),
            Err(Eip8141Error::InvalidSsz("list exceeds its limit"))
        );
    }

    #[test]
    fn union_selector_is_checked() {
        assert_eq!(decode_union(&[1, 9]), Ok(&[9][..]));
        for bytes in [&[][..], &[0, 9], &[2, 9]] {
            assert_eq!(
                decode_union(bytes),
                Err(Eip8141Error::InvalidSsz("invalid union selector"))
            );
        }
    }
}
