use core::ops::{Deref, DerefMut};

use bitcoin::{
    consensus::{self, Encodable},
    Transaction,
};
use borsh::{BorshDeserialize, BorshSerialize};

use crate::common::hashes::calculate_sha256;

#[derive(Clone, PartialEq, Eq, Debug, Hash)]
pub struct CircuitTransaction(pub Transaction);

impl CircuitTransaction {
    pub fn from(transaction: Transaction) -> Self {
        Self(transaction)
    }

    pub fn inner(&self) -> &Transaction {
        &self.0
    }

    pub fn txid(&self) -> [u8; 32] {
        calculate_sha256(&self.mid_state_txid())
    }

    pub fn mid_state_txid(&self) -> [u8; 32] {
        let mut tx_bytes_vec = vec![];
        self.inner()
            .version
            .consensus_encode(&mut tx_bytes_vec)
            .expect("transaction version consensus encoding cannot fail");
        self.inner()
            .input
            .consensus_encode(&mut tx_bytes_vec)
            .expect("transaction input consensus encoding cannot fail");
        self.inner()
            .output
            .consensus_encode(&mut tx_bytes_vec)
            .expect("transaction output consensus encoding cannot fail");
        self.inner()
            .lock_time
            .consensus_encode(&mut tx_bytes_vec)
            .expect("transaction locktime consensus encoding cannot fail");
        calculate_sha256(&tx_bytes_vec)
    }
}

/// Borsh-encodes the transaction as its full consensus bytes, witnesses included.
impl BorshSerialize for CircuitTransaction {
    fn serialize<W: borsh::io::Write>(&self, writer: &mut W) -> borsh::io::Result<()> {
        BorshSerialize::serialize(&consensus::serialize(&self.0), writer)
    }
}

impl BorshDeserialize for CircuitTransaction {
    fn deserialize_reader<R: borsh::io::Read>(reader: &mut R) -> borsh::io::Result<Self> {
        let bytes = Vec::<u8>::deserialize_reader(reader)?;
        consensus::deserialize(&bytes)
            .map(Self)
            .map_err(|error| borsh::io::Error::new(borsh::io::ErrorKind::InvalidData, error))
    }
}

impl Deref for CircuitTransaction {
    type Target = Transaction;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for CircuitTransaction {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl From<Transaction> for CircuitTransaction {
    fn from(tx: Transaction) -> Self {
        Self(tx)
    }
}

impl From<CircuitTransaction> for Transaction {
    fn from(val: CircuitTransaction) -> Self {
        val.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{
        absolute::LockTime, hashes::Hash, transaction::Version, Amount, OutPoint, ScriptBuf,
        Sequence, TxIn, TxOut, Witness,
    };

    #[test]
    fn computes_legacy_txid() {
        let tx = Transaction {
            version: Version(1),
            lock_time: LockTime::from_consensus(0),
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([1; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::from_bytes(vec![0x51]),
                sequence: Sequence(0xffffffff),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        };
        let circuit_tx = CircuitTransaction(tx.clone());

        assert_eq!(circuit_tx.txid(), tx.compute_txid().to_byte_array());
    }

    #[test]
    fn computes_segwit_txid_without_witness() {
        let tx = CircuitTransaction(bitcoin::consensus::deserialize(&hex::decode("0100000000010142ec43062180882d239799f134f7d8e9d104f37d87643e35fda84c47e4fc67a00000000000ffffffff026734000000000000225120e86c9c8c6777f28af40ef0c4cbd8308d27b60c7adf4f668d2433113616ddaa33cf660000000000001976a9149893ea81967d770f07f9bf0f659e3bce155be99a88ac01418a3d2a2182154dfd083cf48bfcd9f7dfb9d09eb46515e0043cdf39b688e9e711a2ce47f0f535191368be52fd706d77eb82eacd293a6a881491cdadf99b1df4400100000000").unwrap()).unwrap());
        let mut txid = tx.txid();
        txid.reverse();
        assert_eq!(
            hex::encode(txid),
            "a6a150fcdbabaf26040f4dea78ff53d794da2807d8600ead4758b065c5339324"
        );
    }

    #[test]
    fn converts_from_and_into_bitcoin_transaction() {
        let original_tx = Transaction {
            version: Version(1),
            lock_time: LockTime::from_consensus(0),
            input: vec![],
            output: vec![],
        };

        let circuit_tx = CircuitTransaction::from(original_tx.clone());
        assert_eq!(circuit_tx.inner(), &original_tx);

        let converted: Transaction = circuit_tx.clone().into();
        assert_eq!(converted, original_tx);
        assert_eq!(converted.compute_txid().to_byte_array(), circuit_tx.txid());
    }

    #[test]
    fn borsh_round_trip_preserves_transaction() {
        let original_tx = Transaction {
            version: Version(1),
            lock_time: LockTime::from_consensus(0),
            input: vec![],
            output: vec![],
        };
        let circuit_tx = CircuitTransaction(original_tx);

        let serialized = borsh::to_vec(&circuit_tx).unwrap();
        let deserialized: CircuitTransaction = borsh::from_slice(&serialized).unwrap();

        assert_eq!(circuit_tx, deserialized);
        assert_eq!(circuit_tx.txid(), deserialized.txid());
    }

    #[test]
    fn borsh_round_trip_preserves_complex_transaction() {
        let mut witness = Witness::new();
        witness.push([1, 2, 3]);

        let tx = Transaction {
            version: Version(1),
            lock_time: LockTime::from_consensus(0),
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: bitcoin::Txid::from_byte_array([0; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::from_bytes(vec![0x76, 0xa9, 0x14]),
                sequence: Sequence(0xffffffff),
                witness,
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x76, 0xa9, 0x14]),
            }],
        };
        let circuit_tx = CircuitTransaction(tx.clone());

        let serialized = borsh::to_vec(&circuit_tx).unwrap();
        let deserialized: CircuitTransaction = borsh::from_slice(&serialized).unwrap();

        assert_eq!(deserialized, circuit_tx);
        assert_eq!(deserialized.txid(), tx.compute_txid().to_byte_array());
    }
}
