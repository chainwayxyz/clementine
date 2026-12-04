use crate::config::SecurityCouncil;
use crate::proto::{self, DepositParams, FeeType, Outpoint, RawSignedTx, TransactionRequest};
use crate::proto::{SignedTxWithType, SignedTxsWithType};
use crate::protocol::deposit::{
    BaseDepositData, DepositData, DepositInfo, DepositType, ReplacementDepositData,
};
use crate::protocol::ids::{
    KickoffId as ProtocolKickoffId, KickoffSlot, RoundIdx, TransactionType,
};
use crate::tx_signing::TransactionRequestData;
use crate::utils::FeePayingType;
use bitcoin::hashes::{sha256d, FromSliceError, Hash};
use bitcoin::{OutPoint, Transaction, Txid, XOnlyPublicKey};
use std::fmt::Display;
use tonic::Status;

pub mod operator;

impl TryFrom<Outpoint> for OutPoint {
    type Error = Status;

    fn try_from(value: Outpoint) -> Result<Self, Self::Error> {
        let txid = value
            .txid
            .ok_or_else(|| Status::invalid_argument("Outpoint txid is missing"))?
            .try_into()
            .map_err(|e| Status::invalid_argument(format!("Invalid outpoint txid: {e}")))?;

        Ok(OutPoint {
            txid,
            vout: value.vout,
        })
    }
}
impl From<OutPoint> for Outpoint {
    fn from(value: OutPoint) -> Self {
        Outpoint {
            txid: Some(value.txid.into()),
            vout: value.vout,
        }
    }
}

impl From<FeePayingType> for FeeType {
    fn from(value: FeePayingType) -> Self {
        match value {
            FeePayingType::CPFP => FeeType::Cpfp,
            FeePayingType::RBF => FeeType::Rbf,
            FeePayingType::RbfWtxidGrind => FeeType::RbfWtxidGrind,
            FeePayingType::NoFunding => FeeType::NoFunding,
        }
    }
}

impl TryFrom<FeeType> for FeePayingType {
    type Error = Status;

    fn try_from(value: FeeType) -> Result<Self, Self::Error> {
        match value {
            FeeType::Cpfp => Ok(FeePayingType::CPFP),
            FeeType::Rbf => Ok(FeePayingType::RBF),
            FeeType::NoFunding => Ok(FeePayingType::NoFunding),
            FeeType::RbfWtxidGrind => Ok(FeePayingType::RbfWtxidGrind),
            _ => Err(Status::invalid_argument("Invalid FeeType variant")),
        }
    }
}

impl From<DepositInfo> for proto::Deposit {
    fn from(value: DepositInfo) -> Self {
        proto::Deposit {
            deposit_outpoint: Some(value.deposit_outpoint.into()),
            deposit_data: Some(value.deposit_type.into()),
        }
    }
}

impl TryFrom<proto::Deposit> for DepositInfo {
    type Error = Status;

    fn try_from(value: proto::Deposit) -> Result<Self, Self::Error> {
        let deposit_outpoint: OutPoint = value
            .deposit_outpoint
            .ok_or_else(|| Status::invalid_argument("No deposit outpoint received"))?
            .try_into()?;

        let deposit_type = value
            .deposit_data
            .ok_or_else(|| Status::invalid_argument("No deposit data received"))?
            .try_into()?;

        Ok(DepositInfo {
            deposit_outpoint,
            deposit_type,
        })
    }
}

impl From<DepositData> for DepositParams {
    fn from(value: DepositData) -> Self {
        let signers: proto::XOnlyPublicKeys = value.get_signer_xonly_pks().into();
        let security_council: proto::SecurityCouncil = value.security_council.into();
        let deposit: proto::Deposit = value.deposit.into();

        DepositParams {
            deposit: Some(deposit),
            signers: Some(signers),
            security_council: Some(security_council),
            bridge_version: u32::from(value.bridge_version),
        }
    }
}

impl TryFrom<DepositParams> for DepositData {
    type Error = Status;

    fn try_from(value: DepositParams) -> Result<Self, Self::Error> {
        let deposit: DepositInfo = value
            .deposit
            .ok_or(Status::invalid_argument("No deposit received"))?
            .try_into()?;
        let signers = value
            .signers
            .ok_or(Status::invalid_argument("No signers received"))?
            .try_into()?;

        let security_council: SecurityCouncil = value
            .security_council
            .ok_or(Status::invalid_argument("No security council received"))?
            .try_into()?;
        let bridge_version = u16::try_from(value.bridge_version)
            .map_err(|_| Status::invalid_argument("bridge version does not fit in u16"))?;
        DepositData::new(bridge_version, deposit, signers, security_council)
            .map_err(|err| Status::invalid_argument(format!("invalid deposit data: {err}")))
    }
}

impl TryFrom<proto::deposit::DepositData> for DepositType {
    type Error = Status;

    fn try_from(value: proto::deposit::DepositData) -> Result<Self, Self::Error> {
        match value {
            proto::deposit::DepositData::BaseDeposit(data) => {
                Ok(DepositType::BaseDeposit(BaseDepositData {
                    evm_address: data.evm_address.try_into().map_err(|e| {
                        Status::invalid_argument(format!(
                            "Failed to convert evm_address to EVMAddress: {e}",
                        ))
                    })?,
                    recovery_taproot_address: data
                        .recovery_taproot_address
                        .parse::<bitcoin::Address<_>>()
                        .map_err(|e| {
                            Status::invalid_argument(format!(
                                "Invalid recovery_taproot_address: {e}"
                            ))
                        })?,
                }))
            }
            proto::deposit::DepositData::ReplacementDeposit(data) => {
                Ok(DepositType::ReplacementDeposit(ReplacementDepositData {
                    old_move_txid: data
                        .old_move_txid
                        .ok_or(Status::invalid_argument("No move_txid received"))?
                        .try_into().map_err(|e| {
                            Status::invalid_argument(format!(
                                "Failed to convert replacement deposit move_txid to bitcoin::Txid: {e}",
                            ))
                        })?,
                }))
            }
        }
    }
}

impl From<DepositType> for proto::deposit::DepositData {
    fn from(value: DepositType) -> Self {
        match value {
            DepositType::BaseDeposit(data) => {
                proto::deposit::DepositData::BaseDeposit(proto::BaseDeposit {
                    evm_address: data.evm_address.0.to_vec(),
                    recovery_taproot_address: data
                        .recovery_taproot_address
                        .assume_checked()
                        .to_string(),
                })
            }
            DepositType::ReplacementDeposit(data) => {
                proto::deposit::DepositData::ReplacementDeposit(proto::ReplacementDeposit {
                    old_move_txid: Some(data.old_move_txid.into()),
                })
            }
        }
    }
}

impl TryFrom<proto::XOnlyPublicKeys> for Vec<XOnlyPublicKey> {
    type Error = Status;

    fn try_from(value: proto::XOnlyPublicKeys) -> Result<Self, Self::Error> {
        let mut xonly_pks = Vec::with_capacity(value.xonly_pks.len());
        for pk in &value.xonly_pks {
            xonly_pks.push(XOnlyPublicKey::from_slice(pk).map_err(|e| {
                Status::invalid_argument(format!("Failed to parse xonly public key: {e}"))
            })?);
        }
        Ok(xonly_pks)
    }
}

impl From<Vec<XOnlyPublicKey>> for proto::XOnlyPublicKeys {
    fn from(value: Vec<XOnlyPublicKey>) -> Self {
        proto::XOnlyPublicKeys {
            xonly_pks: value.iter().map(|pk| pk.serialize().to_vec()).collect(),
        }
    }
}

impl From<SecurityCouncil> for proto::SecurityCouncil {
    fn from(value: SecurityCouncil) -> Self {
        proto::SecurityCouncil {
            pks: value
                .pks()
                .iter()
                .map(|pk| pk.serialize().to_vec())
                .collect(),
            threshold: value.threshold(),
        }
    }
}

impl TryFrom<proto::SecurityCouncil> for SecurityCouncil {
    type Error = Status;

    fn try_from(value: proto::SecurityCouncil) -> Result<Self, Self::Error> {
        let mut pks = Vec::with_capacity(value.pks.len());
        for pk in value.pks {
            pks.push(XOnlyPublicKey::from_slice(&pk).map_err(|e| {
                Status::invalid_argument(format!("Failed to parse xonly public key: {e}"))
            })?);
        }

        SecurityCouncil::new(pks, value.threshold)
            .map_err(|e| Status::invalid_argument(format!("Invalid security council: {e}")))
    }
}

impl TryFrom<RawSignedTx> for bitcoin::Transaction {
    type Error = Status;

    fn try_from(value: RawSignedTx) -> Result<Self, Self::Error> {
        bitcoin::consensus::encode::deserialize(&value.raw_tx)
            .map_err(|e| Status::invalid_argument(format!("Failed to parse raw signed tx: {e}")))
    }
}

impl From<&bitcoin::Transaction> for RawSignedTx {
    fn from(value: &bitcoin::Transaction) -> Self {
        RawSignedTx {
            raw_tx: bitcoin::consensus::encode::serialize(value),
        }
    }
}

impl From<Txid> for proto::Txid {
    fn from(value: Txid) -> Self {
        proto::Txid {
            txid: value.to_byte_array().to_vec(),
        }
    }
}
impl TryFrom<proto::Txid> for Txid {
    type Error = FromSliceError;

    fn try_from(value: proto::Txid) -> Result<Self, Self::Error> {
        Ok(Txid::from_raw_hash(sha256d::Hash::from_slice(&value.txid)?))
    }
}

impl Display for proto::EntityId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match proto::EntityType::try_from(self.kind) {
            Ok(kind) => write!(f, "{kind:?}({})", self.id),
            Err(_) => write!(f, "EntityType {}({})", self.kind, self.id),
        }
    }
}

impl TryFrom<TransactionRequest> for TransactionRequestData {
    type Error = Status;

    fn try_from(request: TransactionRequest) -> Result<Self, Self::Error> {
        let deposit_outpoint: OutPoint = request
            .deposit_outpoint
            .ok_or(Status::invalid_argument("No deposit outpoint received"))?
            .try_into()?;

        let kickoff_id = request
            .kickoff_id
            .ok_or(Status::invalid_argument("No kickoff params received"))?;

        Ok(TransactionRequestData {
            deposit_outpoint,
            kickoff_data: kickoff_id.try_into()?,
        })
    }
}

impl From<TransactionRequestData> for TransactionRequest {
    fn from(value: TransactionRequestData) -> Self {
        TransactionRequest {
            deposit_outpoint: Some(value.deposit_outpoint.into()),
            kickoff_id: Some(value.kickoff_data.into()),
        }
    }
}

impl TryFrom<proto::KickoffId> for crate::protocol::deposit::KickoffData {
    type Error = Status;

    fn try_from(value: proto::KickoffId) -> Result<Self, Self::Error> {
        let operator_xonly_pk =
            XOnlyPublicKey::from_slice(&value.operator_xonly_pk).map_err(|e| {
                Status::invalid_argument(format!("Failed to parse operator_xonly_pk: {e}"))
            })?;
        let round = RoundIdx::from_u32(value.round_idx)
            .map_err(|e| Status::invalid_argument(format!("invalid kickoff round_idx: {e}")))?;
        let slot_index = usize::try_from(value.slot_index)
            .map_err(|e| Status::invalid_argument(format!("slot_index out of range: {e}")))?;
        let slot = match proto::KickoffSlotKind::try_from(value.slot_kind) {
            Ok(proto::KickoffSlotKind::Regular) => KickoffSlot::Regular(slot_index),
            Ok(proto::KickoffSlotKind::Extended) => KickoffSlot::Extended(slot_index),
            Ok(proto::KickoffSlotKind::Unspecified) | Err(_) => {
                return Err(Status::invalid_argument(format!(
                    "invalid or unspecified kickoff slot_kind: {}",
                    value.slot_kind
                )));
            }
        };

        Ok(crate::protocol::deposit::KickoffData::new(
            operator_xonly_pk,
            ProtocolKickoffId::new(round, slot),
        ))
    }
}

impl From<crate::protocol::deposit::KickoffData> for proto::KickoffId {
    fn from(value: crate::protocol::deposit::KickoffData) -> Self {
        let (slot_kind, slot_index) = match value.kickoff_id.slot {
            KickoffSlot::Regular(index) => (proto::KickoffSlotKind::Regular, index),
            KickoffSlot::Extended(index) => (proto::KickoffSlotKind::Extended, index),
        };
        proto::KickoffId {
            operator_xonly_pk: value.operator_xonly_pk.serialize().to_vec(),
            round_idx: value.kickoff_id.round.0 as u32,
            slot_index: slot_index as u32,
            slot_kind: slot_kind as i32,
        }
    }
}

impl From<Vec<(TransactionType, Transaction)>> for SignedTxsWithType {
    fn from(value: Vec<(TransactionType, Transaction)>) -> Self {
        SignedTxsWithType {
            signed_txs: value
                .into_iter()
                .map(|(tx_type, signed_tx)| SignedTxWithType {
                    transaction_type: tx_type.to_string(),
                    raw_tx: bitcoin::consensus::serialize(&signed_tx),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::config::SecurityCouncil;
    use crate::proto::{self, Outpoint};
    use crate::protocol::deposit::KickoffData;
    use crate::protocol::ids::{KickoffId, KickoffSlot, RoundIdx};
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::{hashes::Hash, OutPoint, Txid};

    #[test]
    fn from_bitcoin_outpoint_to_proto_outpoint() {
        let og_outpoint = OutPoint {
            txid: Txid::from_raw_hash(Hash::from_slice(&[0x1F; 32]).unwrap()),
            vout: 0x45,
        };

        let proto_outpoint: Outpoint = og_outpoint.into();
        let bitcoin_outpoint: OutPoint = proto_outpoint.try_into().unwrap();
        assert_eq!(og_outpoint, bitcoin_outpoint);

        let proto_outpoint = Outpoint {
            txid: Some(proto::Txid {
                txid: vec![0x1F; 32],
            }),
            vout: 0x45,
        };
        let bitcoin_outpoint: OutPoint = proto_outpoint.try_into().unwrap();
        assert_eq!(og_outpoint, bitcoin_outpoint);
    }

    #[test]
    fn from_proto_outpoint_to_bitcoin_outpoint() {
        let og_outpoint = Outpoint {
            txid: Some(proto::Txid {
                txid: vec![0x1F; 32],
            }),
            vout: 0x45,
        };

        let bitcoin_outpoint: OutPoint = og_outpoint.clone().try_into().unwrap();
        let proto_outpoint: Outpoint = bitcoin_outpoint.into();
        assert_eq!(og_outpoint, proto_outpoint);

        let bitcoin_outpoint = OutPoint {
            txid: Txid::from_raw_hash(Hash::from_slice(&[0x1F; 32]).unwrap()),
            vout: 0x45,
        };
        let proto_outpoint: Outpoint = bitcoin_outpoint.into();
        assert_eq!(og_outpoint, proto_outpoint);
    }

    #[test]
    fn kickoff_id_rpc_round_trip_preserves_zero_based_round() {
        let operator_xonly_pk = SecretKey::from_slice(&[7; 32])
            .unwrap()
            .x_only_public_key(&clementine_primitives::SECP)
            .0;
        let kickoff = KickoffData::new(
            operator_xonly_pk,
            KickoffId::new(RoundIdx::new(0), KickoffSlot::Extended(7)),
        );

        let rpc: proto::KickoffId = kickoff.into();
        assert_eq!(rpc.round_idx, 0);
        assert_eq!(KickoffData::try_from(rpc).unwrap(), kickoff);
    }

    #[test]
    fn from_txid_to_proto_txid() {
        let og_txid = Txid::from_raw_hash(Hash::from_slice(&[0x1F; 32]).unwrap());

        let rpc_txid: proto::Txid = og_txid.into();
        let rpc_converted_txid: Txid = rpc_txid.try_into().unwrap();
        assert_eq!(og_txid, rpc_converted_txid);
    }

    #[test]
    fn proto_security_council_rejects_empty_keys_and_out_of_range_threshold() {
        let pk = crate::test::common::test_xonly_pk(1).serialize().to_vec();
        let council = |pks: Vec<Vec<u8>>, threshold| proto::SecurityCouncil { pks, threshold };

        assert!(SecurityCouncil::try_from(council(vec![], 1)).is_err());
        assert!(SecurityCouncil::try_from(council(vec![pk.clone()], 0)).is_err());
        assert!(SecurityCouncil::try_from(council(vec![pk.clone()], 2)).is_err());
        assert!(SecurityCouncil::try_from(council(vec![pk], 1)).is_ok());
    }
}
