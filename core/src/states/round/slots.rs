use std::collections::{HashSet, VecDeque};
use std::ops::{Index, IndexMut};

use bitcoin::{OutPoint, Txid, XOnlyPublicKey};

use crate::config::protocol::ProtocolParamset;
use crate::protocol::deposit::DepositData;
use crate::protocol::ids::{KickoffConnector, KickoffId, KickoffSlot, RoundIdx};
use crate::protocol::signed_extended_kickoff_indices;

/// Lifecycle of a round's extended-round generator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum ExtendedRoundState {
    /// The generator can still either open the extended round or be burned.
    #[default]
    Available,
    /// The canonical extended round spent the generator and created extended kickoff connectors.
    Open,
    /// A non-extended-round transaction spent the generator, permanently closing the round.
    Burned,
}

impl ExtendedRoundState {
    pub(super) fn is_available(self) -> bool {
        self == Self::Available
    }

    pub(super) fn is_open(self) -> bool {
        self == Self::Open
    }

    fn generator_is_consumed(self) -> bool {
        !self.is_available()
    }
}

/// Connector usage and completion policy for one round.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RoundKickoffs {
    /// Slots whose kickoff connector was already spent.
    pub(super) used: HashSet<KickoffSlot>,
    /// Slots whose reimbursement connector was already spent. These connectors serve the kickoffs
    /// of the round before this one.
    pub(super) used_reimburses: HashSet<KickoffSlot>,
    /// Whether the extended-round generator is still available, opened, or burned.
    pub(super) extended_round: ExtendedRoundState,
    /// Whether ending this round was explicitly requested.
    pub(super) end_requested: bool,
}

impl RoundKickoffs {
    /// All kickoff slots of the round; extended slots only exist once the extended round is open.
    fn slots(&self, paramset: &ProtocolParamset) -> impl Iterator<Item = KickoffSlot> {
        let extended_count = if self.extended_round.is_open() {
            paramset.extended_round_num_kickoffs
        } else {
            0
        };
        (0..paramset.num_kickoffs_per_round)
            .map(KickoffSlot::Regular)
            .chain((0..extended_count).map(KickoffSlot::Extended))
    }

    /// Number of kickoff spends after which unused connectors should be burned: the configured
    /// number, capped by the kickoff slots the round has or can still open.
    ///
    /// Counting the slots of an unopened extended round keeps a round configured for it from
    /// burning the generator before its extended round opens.
    pub(super) fn kickoff_limit(
        &self,
        paramset: &ProtocolParamset,
        end_round_after_num_kickoffs: usize,
    ) -> usize {
        let extended = match self.extended_round {
            ExtendedRoundState::Burned => 0,
            ExtendedRoundState::Available | ExtendedRoundState::Open => {
                paramset.extended_round_num_kickoffs
            }
        };
        end_round_after_num_kickoffs
            .max(1)
            .min(paramset.num_kickoffs_per_round + extended)
    }

    /// True once every connector of the round and the extended-round generator are consumed.
    ///
    /// The reimbursement connectors count, so a round cannot end before the previous round's
    /// kickoffs are settled. Ending it earlier would let a watchtower slash the operator for those
    /// connectors.
    ///
    /// The last round an operator can take kickoffs in is not gated this way, because the round
    /// carrying its reimbursement connectors is never entered.
    pub(super) fn is_complete(&self, paramset: &ProtocolParamset) -> bool {
        self.extended_round.generator_is_consumed()
            && self.slots(paramset).all(|slot| self.used.contains(&slot))
            && self
                .slots(paramset)
                .all(|slot| self.used_reimburses.contains(&slot))
    }

    /// True once leftover connectors should be burned so the round can end.
    ///
    /// Claimable reimburses keep leftover kickoff slots available: EndRound cannot happen until
    /// those connectors are spent anyway, and burning earlier would strand kickoff capacity for
    /// the rest of that wait.
    pub(super) fn should_burn_unused(
        &self,
        paramset: &ProtocolParamset,
        end_round_after_num_kickoffs: usize,
        claimable_reimburses: &HashSet<KickoffSlot>,
    ) -> bool {
        claimable_reimburses.is_empty()
            && !self.is_complete(paramset)
            && (self.end_requested
                || self.used.len() >= self.kickoff_limit(paramset, end_round_after_num_kickoffs))
    }

    /// Marks the round for ending only after at least one kickoff connector was used.
    pub(super) fn request_end(&mut self) -> bool {
        if self.used.is_empty() {
            return false;
        }
        self.end_requested = true;
        true
    }

    pub(super) fn open_extended_round(&mut self) -> bool {
        if !self.extended_round.is_available() {
            return false;
        }
        self.extended_round = ExtendedRoundState::Open;
        true
    }

    pub(super) fn burn_extended_round(&mut self) -> bool {
        if !self.extended_round.is_available() {
            return false;
        }
        self.extended_round = ExtendedRoundState::Burned;
        true
    }

    /// Every connector of the round that is still unspent, so the operator can burn it before
    /// EndRound.
    ///
    /// While the extended round is available its generator is listed instead of the extended
    /// connectors it would have created, since those do not exist yet.
    pub(super) fn unspent_connectors(&self, paramset: &ProtocolParamset) -> Vec<KickoffConnector> {
        let mut connectors = self
            .slots(paramset)
            .filter(|slot| !self.used.contains(slot))
            .map(KickoffSlot::connector)
            .collect::<Vec<_>>();
        connectors.extend(
            self.slots(paramset)
                .filter(|slot| !self.used_reimburses.contains(slot))
                .map(KickoffConnector::reimburse_for),
        );
        if self.extended_round.is_available() {
            connectors.push(KickoffConnector::ExtendedRoundGenerator);
        }
        connectors
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) enum KickoffRequestState {
    Pending,
    Assigned { kickoff_id: KickoffId },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct KickoffRequest {
    pub(super) move_to_vault_txid: bitcoin::Txid,
    pub(super) deposit_data: DepositData,
    pub(super) state: KickoffRequestState,
}

impl KickoffRequest {
    fn matches_identity(
        &self,
        move_to_vault_txid: bitcoin::Txid,
        deposit_data: &DepositData,
    ) -> bool {
        self.move_to_vault_txid == move_to_vault_txid
            || self.deposit_data.get_deposit_outpoint() == deposit_data.get_deposit_outpoint()
    }
}

/// Pending and assigned kickoff requests for one operator.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct KickoffRequests {
    entries: VecDeque<KickoffRequest>,
}

impl KickoffRequests {
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn insert(
        &mut self,
        move_to_vault_txid: bitcoin::Txid,
        deposit_data: DepositData,
    ) -> bool {
        if self
            .entries
            .iter()
            .any(|request| request.matches_identity(move_to_vault_txid, &deposit_data))
        {
            return false;
        }

        self.entries.push_back(KickoffRequest {
            move_to_vault_txid,
            deposit_data,
            state: KickoffRequestState::Pending,
        });
        true
    }

    /// Whether a request is still waiting for a kickoff slot.
    pub(super) fn has_pending(&self) -> bool {
        self.entries
            .iter()
            .any(|request| matches!(request.state, KickoffRequestState::Pending))
    }

    pub(super) fn pending_move_txids(&self) -> Vec<Txid> {
        self.entries
            .iter()
            .filter(|request| matches!(request.state, KickoffRequestState::Pending))
            .map(|request| request.move_to_vault_txid)
            .collect()
    }

    pub(super) fn drop_pending(&mut self, move_txids: &HashSet<Txid>) -> bool {
        let before = self.entries.len();
        self.entries.retain(|request| {
            !matches!(request.state, KickoffRequestState::Pending)
                || !move_txids.contains(&request.move_to_vault_txid)
        });
        before != self.entries.len()
    }

    /// Assigns as many queued requests as possible to regular slots first and then
    /// deposit-signed extended slots.
    pub(super) fn claim_pending_assignments(
        &mut self,
        round_idx: RoundIdx,
        kickoffs: &RoundKickoffs,
        paramset: &ProtocolParamset,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Vec<(KickoffId, DepositData)> {
        let pending_indices = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(idx, request)| {
                matches!(request.state, KickoffRequestState::Pending).then_some(idx)
            })
            .collect::<Vec<_>>();
        let mut taken = self.taken_slots(round_idx, kickoffs);
        let mut assignments = Vec::new();
        for request_idx in pending_indices {
            let deposit_outpoint = self.entries[request_idx]
                .deposit_data
                .get_deposit_outpoint();
            // Extended slots are signed per deposit, so an unassignable request must not block
            // requests queued behind it.
            let Some(slot) = Self::free_slot(
                round_idx,
                deposit_outpoint,
                kickoffs,
                paramset,
                &taken,
                operator_xonly_pk,
            ) else {
                continue;
            };
            taken.insert(slot);

            let kickoff_id = KickoffId::new(round_idx, slot);
            let request = &mut self.entries[request_idx];
            request.state = KickoffRequestState::Assigned { kickoff_id };
            assignments.push((kickoff_id, request.deposit_data.clone()));
        }

        assignments
    }

    /// Returns whether an in-flight or assignable request still needs an unspent round slot.
    pub(super) fn keeps_round_open(
        &self,
        round_idx: RoundIdx,
        kickoffs: &RoundKickoffs,
        paramset: &ProtocolParamset,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> bool {
        let taken = self.taken_slots(round_idx, kickoffs);

        self.entries.iter().any(|request| match request.state {
            KickoffRequestState::Assigned { kickoff_id } if kickoff_id.round == round_idx => {
                !kickoffs.used.contains(&kickoff_id.slot)
            }
            KickoffRequestState::Pending => Self::free_slot(
                round_idx,
                request.deposit_data.get_deposit_outpoint(),
                kickoffs,
                paramset,
                &taken,
                operator_xonly_pk,
            )
            .is_some(),
            _ => false,
        })
    }

    /// Reconciles a connector spend with assigned and pending requests.
    ///
    /// `canonical_move_txid` is `Some` only when the spend is a canonical kickoff for this
    /// operator. A payload that merely looks like a kickoff is not enough to mark a request done.
    pub(super) fn reconcile_kickoff_spend(
        &mut self,
        kickoff_id: KickoffId,
        canonical_move_txid: Option<Txid>,
    ) {
        if let Some(request_idx) = self.assigned_request_idx(kickoff_id) {
            if canonical_move_txid == Some(self.entries[request_idx].move_to_vault_txid) {
                self.entries.remove(request_idx);
            } else {
                self.entries[request_idx].state = KickoffRequestState::Pending;
                if let Some(matching_idx) = canonical_move_txid
                    .and_then(|move_txid| self.matching_request_idx(move_txid))
                    .filter(|idx| *idx != request_idx)
                {
                    self.entries.remove(matching_idx);
                }
            }
            return;
        }

        if let Some(request_idx) =
            canonical_move_txid.and_then(|move_txid| self.matching_request_idx(move_txid))
        {
            self.entries.remove(request_idx);
        }
    }

    fn taken_slots(&self, round_idx: RoundIdx, kickoffs: &RoundKickoffs) -> HashSet<KickoffSlot> {
        let mut taken = kickoffs.used.clone();
        taken.extend(
            self.entries
                .iter()
                .filter_map(|request| match request.state {
                    KickoffRequestState::Assigned { kickoff_id }
                        if kickoff_id.round == round_idx =>
                    {
                        Some(kickoff_id.slot)
                    }
                    _ => None,
                }),
        );
        taken
    }

    fn assigned_request_idx(&self, kickoff_id: KickoffId) -> Option<usize> {
        self.entries.iter().position(|request| match request.state {
            KickoffRequestState::Assigned {
                kickoff_id: assigned,
            } => assigned == kickoff_id,
            KickoffRequestState::Pending => false,
        })
    }

    fn matching_request_idx(&self, move_txid: Txid) -> Option<usize> {
        self.entries
            .iter()
            .position(|request| request.move_to_vault_txid == move_txid)
    }

    // Check regular slots first, then extended slots if the extended round is open for unused connectors.
    fn free_slot(
        round_idx: RoundIdx,
        deposit_outpoint: OutPoint,
        kickoffs: &RoundKickoffs,
        paramset: &ProtocolParamset,
        taken: &HashSet<KickoffSlot>,
        operator_xonly_pk: XOnlyPublicKey,
    ) -> Option<KickoffSlot> {
        // The extra round after the last active round only provides reimbursement connectors.
        if round_idx.0 >= paramset.num_round_txs {
            return None;
        }
        let free_regular = (0..paramset.num_kickoffs_per_round)
            .map(KickoffSlot::Regular)
            .find(|slot| !taken.contains(slot));
        if free_regular.is_some() || !kickoffs.extended_round.is_open() {
            return free_regular;
        }

        signed_extended_kickoff_indices(paramset, deposit_outpoint, operator_xonly_pk, round_idx)
            .into_iter()
            .map(KickoffSlot::Extended)
            .find(|slot| !taken.contains(slot))
    }
}

impl Index<usize> for KickoffRequests {
    type Output = KickoffRequest;

    fn index(&self, index: usize) -> &Self::Output {
        &self.entries[index]
    }
}

impl IndexMut<usize> for KickoffRequests {
    fn index_mut(&mut self, index: usize) -> &mut Self::Output {
        &mut self.entries[index]
    }
}
