use super::utils::*;
#[cfg(feature = "script")]
use crate::treepp::*;
use bitcoin::hashes::{hash160, Hash};
#[cfg(feature = "script")]
use bitcoin::Witness;
use serde::{Deserialize, Serialize};

type HashOut = [u8; 20];
pub type PublicKey = Vec<HashOut>;
pub type SecretKey = Vec<u8>;

/// Parameters for the [`Winternitz`] struct.
#[derive(Serialize, Deserialize, Eq, PartialEq, Hash, Clone, Copy)]
pub struct Parameters {
    /// Number of digits per message (including zero padding at the end).
    pub(super) message_digit_len: u32,
    /// Number of bits per digit.
    pub(super) log2_base: u32,
    /// Number of digits per checksum.
    pub(super) checksum_digit_len: u32,
}

impl Parameters {
    /// Creates parameters for messages of the given number of digits of the given base.
    ///
    /// The log2_base must be in the range `4..=8`.
    pub const fn new(message_digit_len: u32, log2_base: u32) -> Self {
        assert!(
            4 <= log2_base && log2_base <= 8,
            "log2_base must be in the range 4..=8"
        );
        Parameters {
            message_digit_len,
            log2_base,
            checksum_digit_len: log_base_ceil(
                ((1 << log2_base) - 1) * message_digit_len + 1,
                1 << log2_base,
            ),
        }
    }

    /// Creates parameters for messages of the given bit length and for digits of the given base.
    ///
    /// The log2_base must be in the range `4..=8`.
    pub const fn new_by_bit_length(message_n_bits: u32, log2_base: u32) -> Self {
        let message_digit_len = message_n_bits.div_ceil(log2_base);
        Self::new(message_digit_len, log2_base)
    }

    /// Maximum value of a digit
    pub const fn max_digit(&self) -> u32 {
        (1 << self.log2_base) - 1
    }

    /// Maximum byte length of supported messages.
    pub const fn message_byte_len(&self) -> u32 {
        (self.message_digit_len * self.log2_base).div_ceil(8)
    }

    /// Total number of digits (message plus checksum).
    pub const fn total_digit_len(&self) -> u32 {
        self.message_digit_len + self.checksum_digit_len
    }
}

/// Returns the secret key for given digit, appending the representation of it in bigger endian bytes to the message secret key
pub fn secret_key_for_digit(secret_key: &SecretKey, mut digit_index: u32) -> hash160::Hash {
    let mut secret_i = secret_key.clone();
    while digit_index > 0 {
        secret_i.push((digit_index & 255) as u8);
        digit_index >>= 8;
    }
    hash160::Hash::hash(&secret_i)
}

/// Returns the signature of a given digit, requires the digit index to modify the secret key for each digit
pub fn digit_signature(secret_key: &SecretKey, digit_index: u32, message_digit: u32) -> HashOut {
    let mut hash = secret_key_for_digit(secret_key, digit_index);
    for _ in 0..message_digit {
        hash = hash160::Hash::hash(&hash[..]);
    }
    *hash.as_byte_array()
}

/// Returns the public key of a given digit, requires the digit index to modify the secret key for each digit
fn public_key_for_digit(ps: &Parameters, secret_key: &SecretKey, digit_index: u32) -> HashOut {
    let mut hash = secret_key_for_digit(secret_key, digit_index);
    for _ in 0..ps.max_digit() {
        hash = hash160::Hash::hash(&hash[..]);
    }
    *hash.as_byte_array()
}

/// Returns the public key for the given secret key and the parameters
pub fn generate_public_key(ps: &Parameters, secret_key: &SecretKey) -> PublicKey {
    let mut public_key = PublicKey::with_capacity(ps.total_digit_len() as usize);
    for i in 0..ps.total_digit_len() {
        public_key.push(public_key_for_digit(ps, secret_key, i));
    }
    public_key
}

/// Computes the checksum for the given message.
fn checksum(ps: &Parameters, message_digits: &[u32]) -> u32 {
    debug_assert_eq!(message_digits.len(), ps.message_digit_len as usize);

    let sum: u32 = message_digits.iter().sum();
    ps.max_digit() * ps.message_digit_len - sum
}

/// Appends the checksum to the end of the message.
fn add_message_checksum(ps: &Parameters, mut message_digits: Vec<u32>) -> Vec<u32> {
    debug_assert_eq!(message_digits.len(), ps.message_digit_len as usize);

    let checksum_digits = checksum_to_digits(
        checksum(ps, &message_digits),
        ps.max_digit() + 1,
        ps.checksum_digit_len,
    );
    message_digits.extend(checksum_digits);
    message_digits
}

/// The digits of `message` followed by their checksum digits: the digits a signature signs.
pub fn message_digits(ps: &Parameters, message: &[u8]) -> Vec<u32> {
    add_message_checksum(
        ps,
        message_to_digits(ps.message_digit_len, ps.log2_base, message),
    )
}

/// Whether `signature` signs `digit` for the digit public key `public_key`.
pub fn verify_digit(ps: &Parameters, signature: HashOut, public_key: HashOut, digit: u32) -> bool {
    if digit > ps.max_digit() {
        return false;
    }
    let mut hash = signature;
    for _ in digit..ps.max_digit() {
        hash = *hash160::Hash::hash(&hash).as_byte_array();
    }
    hash == public_key
}

/// Listpick Winternitz signatures. Verification leaves recovered message digits on the stack.
#[cfg(feature = "script")]
#[derive(Debug, Clone, Copy, Default)]
pub struct Winternitz;

#[cfg(feature = "script")]
impl Winternitz {
    pub const fn new() -> Self {
        Self
    }

    /// Creates a Winternitz signature for the given `secret_key` and `digits`.
    ///
    /// ## Output format
    ///
    /// - `hash(digits[0])`
    /// - `digits[0]`
    /// - `hash(digits[1])`
    /// - `digits[1]`
    /// - ...
    /// - `hash(digits[n + m - 1])`
    /// - `digits[n + m - 1]`
    ///
    /// There are `n` message digits followed by `m` checksum digits.
    /// The checksum is computed internally.
    pub fn sign_digits(
        &self,
        ps: &Parameters,
        secret_key: &SecretKey,
        message_digits: Vec<u32>,
    ) -> Witness {
        let digits = add_message_checksum(ps, message_digits);
        let mut result = Witness::new();
        for i in 0..ps.total_digit_len() {
            let sig = digit_signature(secret_key, i, digits[i as usize]);
            // FIXME: Do trailing zeroes violate Bitcoin Script's minimum data push requirement?
            //        Maybe the script! macro removes the zeroes.
            //        There is a 1/256 chance that a signature contains a trailing zero.
            result.push(sig);
            result.push(bitcoin_representation(digits[i as usize] as i32));
        }
        result
    }

    /// Creates a Winternitz signature for the given `secret_key` and `message`.
    ///
    /// The message is internally converted into digits.
    pub fn sign(&self, ps: &Parameters, secret_key: &SecretKey, message: &[u8]) -> Witness {
        self.sign_digits(
            ps,
            secret_key,
            message_to_digits(ps.message_digit_len, ps.log2_base, message),
        )
    }

    /// Returns a Bitcoin script that verifies a Winternitz signature for the given `public_key`.
    ///
    /// ## Precondition
    ///
    /// Signature (hash and digit pairs) is at the stack top.
    ///
    /// ## Postcondition
    ///
    /// The recovered message digits are on the stack top.
    /// The checksum is consumed.
    pub fn checksig_verify(&self, ps: &Parameters, public_key: &PublicKey) -> Script {
        script! {
            { self.verify_digits(ps, public_key) }
            { self.verify_checksum(ps) }
        }
    }

    /// Returns a Bitcoin script that verifies a Winternitz signature for the given `public_key`.
    ///
    /// ## Precondition
    ///
    /// Signature (hash and digit pairs) is at the stack top.
    ///
    /// ## Postcondition
    ///
    /// The message and checksum are consumed.
    pub fn checksig_verify_and_clear_stack(
        &self,
        ps: &Parameters,
        public_key: &PublicKey,
    ) -> Script {
        script! {
            { self.verify_digits(ps, public_key) }
            { self.verify_checksum(ps) }
            for _ in 0..(ps.message_digit_len) / 2 {
                OP_2DROP
            }
            if ps.message_digit_len % 2 == 1 {
                OP_DROP
            }
        }
    }

    /// Listpick verification: build a half-length hash list and `OP_PICK` the matching entry.
    ///
    /// Approximate max stack depth: `2 * total_digit_len + (2 ^ log2_base) / 2`.
    fn verify_digits(&self, ps: &Parameters, public_key: &PublicKey) -> Script {
        script! {
            for digit_index in 0..ps.total_digit_len() {
                //two OP_SWAP's are necessary since the signature hash is never on top of the stack. Order of them can be optimized in the future to negate one of the OP_SWAP's.
                OP_SWAP
                OP_SIZE
                { 20 } OP_EQUALVERIFY
                OP_SWAP
                // See https://github.com/BitVM/BitVM/issues/35
                { ps.max_digit() }
                OP_MIN
                OP_DUP
                OP_TOALTSTACK
                { ps.max_digit().div_ceil(2) }
                OP_2DUP
                OP_LESSTHAN
                OP_IF
                    OP_DROP
                    OP_TOALTSTACK
                    for _ in 0..ps.max_digit().div_ceil(2)  {
                        OP_HASH160
                    }
                OP_ELSE
                    OP_SUB
                    OP_TOALTSTACK
                OP_ENDIF
                for _ in 0..ps.max_digit()/2 {
                    OP_DUP OP_HASH160
                }
                OP_FROMALTSTACK
                OP_PICK
                { (public_key[ps.total_digit_len() as usize - 1 - digit_index as usize]).to_vec() }
                OP_EQUALVERIFY
                for _ in 0..(ps.max_digit() + 1) / 4 {
                    OP_2DROP
                }
            }
        }
    }

    /// Returns a Bitcoin script that verifies the message checksum.
    ///
    /// ## Precondition
    ///
    /// - `digits[n + m - 1]`
    /// - `digits[n + m - 2]`
    /// - ...
    /// - `digits[0]` (alt stack top)
    ///
    /// On the alt stack, there are `m` checksum digits followed by `n` message digits.
    /// The digits order is flipped.
    ///
    /// ## Postcondition
    ///
    /// - `digits[0]`
    /// - `digits[1]`
    /// - ...
    /// - `digits[n - 1]` (stack top)
    ///
    /// The input is consumed from the alt stack.
    fn verify_checksum(&self, ps: &Parameters) -> Script {
        script! {
            OP_FROMALTSTACK OP_DUP OP_NEGATE
            for _ in 1..ps.message_digit_len {
                OP_FROMALTSTACK OP_TUCK OP_SUB // sum the digits and tuck them before the sum so they are stored for later
            }
            { ps.max_digit() * ps.message_digit_len }
            OP_ADD
            OP_FROMALTSTACK
            for _ in 0..ps.checksum_digit_len - 1 {
                for _ in 0..ps.log2_base {
                    OP_DUP OP_ADD
                }
                OP_FROMALTSTACK
                OP_ADD
            }
            OP_EQUALVERIFY
        }
    }
}

#[cfg(all(test, feature = "script"))]
mod tests {
    use super::*;
    use bitcoin::hex::FromHex;
    use rand010::rngs::ChaCha20Rng;
    use rand010::{RngExt, SeedableRng};
    use std::sync::{LazyLock, Mutex};

    static MALICIOUS_RNG: LazyLock<Mutex<ChaCha20Rng>> =
        LazyLock::new(|| Mutex::new(ChaCha20Rng::seed_from_u64(337)));

    const SAMPLE_SECRET_KEY: &str = "b138982ce17ac813d505b5b40b665d404e9528e7";
    const TEST_COUNT: u32 = 20;

    // This test is not extensive and definitely misses corner cases
    fn try_malicious(ps: &Parameters) -> Script {
        let mut rng = MALICIOUS_RNG.lock().unwrap();
        let ind = rng.random_range(0..ps.total_digit_len());
        let type_of_action = rng.random_range(0..2);
        script! {
            for _ in 0..ind {
                OP_TOALTSTACK OP_TOALTSTACK
            }
            if type_of_action == 0 {
                OP_DROP {-1}
            } else {
                OP_TOALTSTACK
                for _ in 0..(rng.random_range(1..20)) {
                    OP_HASH160
                }
                OP_FROMALTSTACK
            }
            for _ in 0..ind {
                OP_FROMALTSTACK OP_FROMALTSTACK
            }
        }
    }

    fn test_script(
        ps: &Parameters,
        standard_script: Script,
        message_checker: Script,
        desired_outcome: bool,
    ) {
        println!(
            "Winternitz signature size:\n \t{:?} bytes / {:?} bits \n\t{:?} bytes / bit\n",
            standard_script.len(),
            ps.message_digit_len * ps.log2_base,
            standard_script.len() as f64 / (ps.message_digit_len * ps.log2_base) as f64
        );
        if desired_outcome {
            assert!(
                execute_script(standard_script.push_script(message_checker.clone().compile()))
                    .success
            );
        } else {
            assert!(
                !execute_script(standard_script.clone()).success
                    || execute_script(standard_script.push_script(message_checker.compile()))
                        .success
            );
        }
    }

    fn run_winternitz_test(
        ps: &Parameters,
        secret_key: &SecretKey,
        public_key: &PublicKey,
        message: &[u8],
        message_checker: Script,
        desired_outcome: bool,
    ) {
        let o = Winternitz::new();
        let standard_script = script! {
            { o.sign(ps, secret_key, message) }
            if !desired_outcome {
                 { try_malicious(ps) }
            }
            { o.checksig_verify(ps, public_key) }
        };

        println!(
            "For message_digit_len: {} and log2_base: {} =>",
            ps.message_digit_len, ps.log2_base,
        );
        test_script(ps, standard_script, message_checker, desired_outcome);
        if desired_outcome {
            let message_remove_script = script! {
                { o.sign(ps, secret_key, message) }
                { o.checksig_verify_and_clear_stack(ps, public_key) }
                OP_TRUE
            };
            assert!(execute_script(message_remove_script).success);
        }
    }

    fn sample_secret_key() -> SecretKey {
        Vec::<u8>::from_hex(SAMPLE_SECRET_KEY).expect("Invalid hex string")
    }

    fn void_message_checker(ps: &Parameters, message: &[u8]) -> Script {
        let message_digits = message_to_digits(ps.message_digit_len, ps.log2_base, message);
        script! {
            for i in (0..ps.message_digit_len).rev() {
                { message_digits[i as usize] }
                if i == 0 {
                    OP_EQUAL
                } else {
                    OP_EQUALVERIFY
                }
            }
        }
    }

    #[test]
    fn test_winternitz_with_actual_message_success() {
        let secret_key = sample_secret_key();
        let ps = Parameters::new_by_bit_length(32, 4);
        let public_key = generate_public_key(&ps, &secret_key);

        let message = 860033_u32;
        let message_bytes = message.to_le_bytes();

        let s = script! {
            { Winternitz::new().sign(&ps, &secret_key, message_bytes.as_ref()) }
            { Winternitz::new().checksig_verify(&ps, &public_key) }
            { digits_to_number::<8, 4>() }
            { message }
            OP_EQUAL
        };
        run(s);
    }

    #[test]
    fn test_winternitz_success() {
        let secret_key = sample_secret_key();
        let mut prng = ChaCha20Rng::seed_from_u64(37);
        for _ in 0..TEST_COUNT {
            let ps = Parameters::new(prng.random_range(1..200), prng.random_range(4..=8));
            let message_byte_size = ps.message_digit_len * ps.log2_base / 8;
            let mut message = vec![0u8; message_byte_size as usize];
            for i in 0..message_byte_size {
                message[i as usize] = prng.random_range(0u8..=255);
            }
            let public_key = generate_public_key(&ps, &secret_key);
            run_winternitz_test(
                &ps,
                &secret_key,
                &public_key,
                &message,
                void_message_checker(&ps, &message),
                true,
            );
        }
    }

    #[test]
    fn test_winternitz_fail() {
        let secret_key = sample_secret_key();
        let mut prng = ChaCha20Rng::seed_from_u64(37);
        for _ in 0..TEST_COUNT {
            let ps = Parameters::new(prng.random_range(1..200), prng.random_range(4..=8));
            let message_byte_size = ps.message_digit_len * ps.log2_base / 8;
            let mut message = vec![0u8; message_byte_size as usize];
            for i in 0..message_byte_size {
                message[i as usize] = prng.random_range(0u8..=255);
            }
            let public_key = generate_public_key(&ps, &secret_key);
            run_winternitz_test(
                &ps,
                &secret_key,
                &public_key,
                &message,
                void_message_checker(&ps, &message),
                false,
            );
        }
    }
}
