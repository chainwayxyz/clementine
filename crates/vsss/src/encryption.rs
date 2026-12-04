//! The SHA-256 stream cipher that encrypts Argo labels under VSSS share keys.

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use sha2::{Digest, Sha256};

/// Bytes per symmetric key (256 bits) and per keystream block.
pub const KEY_BYTES: usize = 32;

/// A stream-cipher ciphertext, one byte per plaintext byte.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct Ciphertext(pub Vec<u8>);

/// Hierarchical nonce identifying which entry a key encrypts.
/// Distinct entries under one key must use distinct nonces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Nonce(pub Vec<u16>);

impl Nonce {
    /// The empty nonce `[]`.
    pub fn new() -> Self {
        Self(Vec::new())
    }

    /// Returns `self ++ [value]`.
    pub fn push(&self, value: u16) -> Self {
        let mut v = self.0.clone();
        v.push(value);
        Self(v)
    }

    /// Returns `self ++ [value]`, panicking if `value` does not fit in `u16`.
    pub fn push_usize(&self, value: usize) -> Self {
        self.push(u16::try_from(value).expect("nonce component exceeds u16::MAX"))
    }

    /// `SHA256` of the little-endian nonce components.
    fn hash(&self) -> [u8; 32] {
        let bytes: Vec<u8> = self.0.iter().flat_map(|v| v.to_le_bytes()).collect();
        Sha256::digest(bytes).into()
    }
}

/// SHA-256 counter-mode stream cipher:
/// `c_j = m_j xor H_{floor(j/32)}[j mod 32]` with
/// `H_i = SHA256(key || nonce_hash || i)`, `i` as a little-endian `u32`.
/// Every block needs the key, so a known plaintext block reveals no other block.
/// Encryption and decryption are the same map.
fn sha_stream(key: &[u8; KEY_BYTES], nonce: &Nonce, data: &[u8]) -> Vec<u8> {
    let mut prefix = Sha256::new();
    prefix.update(key);
    prefix.update(nonce.hash());
    let mut out = Vec::with_capacity(data.len());
    for (i, chunk) in (0u32..).zip(data.chunks(KEY_BYTES)) {
        let block = prefix.clone().chain_update(i.to_le_bytes()).finalize();
        out.extend(chunk.iter().zip(block.iter()).map(|(m, k)| m ^ k));
    }
    out
}

/// A 256-bit symmetric key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Key(pub [u8; KEY_BYTES]);

impl Key {
    /// `SHA256(bytes)` as a key.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Encrypts `plaintext` under this key and `nonce`.
    pub fn encrypt(&self, nonce: &Nonce, plaintext: &[u8]) -> Ciphertext {
        Ciphertext(sha_stream(&self.0, nonce, plaintext))
    }

    /// Inverse of [`Key::encrypt`].
    pub fn decrypt(&self, nonce: &Nonce, ciphertext: &Ciphertext) -> Vec<u8> {
        sha_stream(&self.0, nonce, &ciphertext.0)
    }
}

/// Redacted: a key must not reach logs.
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_roundtrip_and_separation() {
        let key = Key::from_bytes(b"key");
        for len in 0..100 {
            let m: Vec<u8> = (0..len).collect();
            let n = Nonce::new().push(7);
            assert_eq!(key.decrypt(&n, &key.encrypt(&n, &m)), m);
        }
        let m = vec![0x11; 16];
        assert_ne!(
            key.encrypt(&Nonce::new().push(1), &m),
            key.encrypt(&Nonce::new().push(2), &m)
        );
        let other = Key::from_bytes(b"other");
        let n = Nonce::new();
        assert_ne!(other.decrypt(&n, &key.encrypt(&n, &m)), m);
    }

    /// The keystream is the documented blocks, cut at the plaintext length.
    #[test]
    fn keystream_is_sha256_of_key_nonce_and_counter() {
        let key = Key::from_bytes(b"key");
        let n = Nonce::new().push(3).push(9);
        let block = |i: u32| {
            let nonce_hash = Sha256::digest([3, 0, 9, 0]);
            Sha256::new()
                .chain_update(Sha256::digest(b"key"))
                .chain_update(nonce_hash)
                .chain_update(i.to_le_bytes())
                .finalize()
        };
        let mut stream = block(0).to_vec();
        stream.extend_from_slice(&block(1)[..8]);
        assert_eq!(key.encrypt(&n, &[0; KEY_BYTES + 8]).0, stream);
    }

    /// A known first plaintext block must not decrypt the second block by hashing its keystream.
    #[test]
    fn known_block_does_not_reveal_next_block() {
        let key = Key::from_bytes(b"key");
        let n = Nonce::new().push(7);
        let m: Vec<u8> = (0..2 * KEY_BYTES as u8).collect();
        let ct = key.encrypt(&n, &m);
        let (first, second) = ct.0.split_at(KEY_BYTES);
        let first_stream: Vec<u8> = first.iter().zip(&m).map(|(c, p)| c ^ p).collect();
        let chained = Sha256::digest(&first_stream);
        let guess: Vec<u8> = second.iter().zip(&chained).map(|(c, k)| c ^ k).collect();
        assert_ne!(guess.as_slice(), &m[KEY_BYTES..]);
    }

    #[test]
    fn debug_output_redacts_the_key() {
        assert_eq!(format!("{:?}", Key::from_bytes(b"key")), "Key(..)");
    }
}
