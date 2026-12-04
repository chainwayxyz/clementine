use bitcoin::XOnlyPublicKey;

use crate::database::DatabaseTransaction;
use crate::events::SystemEvent;
use clementine_errors::BridgeError;

use super::{
    any_machine::AnyMachine,
    garbled_challenge::GarbledChallengeStateMachine,
    kickoff_watcher::KickoffWatcher,
    machine::StateMachine,
    round::{RoundEvent, RoundStateMachine},
    StateManager,
};

impl StateManager {
    /// Handles the system events.
    pub async fn handle_event(
        &mut self,
        event: SystemEvent,
        dbtx: DatabaseTransaction<'_>,
    ) -> Result<(), BridgeError> {
        match event {
            SystemEvent::NewOperator { operator_data } => {
                // The same operator is dispatched again on every startup, and a repeat must not
                // restart its machine, only let it re-check its round against the new config.
                if self.find_round_machine(operator_data.xonly_pk).is_some() {
                    return self
                        .handle_round_request(
                            dbtx,
                            operator_data.xonly_pk,
                            RoundEvent::OperatorRestarted,
                        )
                        .await;
                }

                let mut context = self.new_request_context();
                let machine =
                    StateMachine::new(RoundStateMachine::new(operator_data), &mut context).await?;

                self.add_machine(AnyMachine::Round(machine), &context, dbtx)
                    .await?;
            }
            SystemEvent::NewKickoffWatcher {
                operator_data,
                reset,
            } => {
                let mut context = self.new_request_context();
                let machine = AnyMachine::KickoffWatcher(
                    StateMachine::new(
                        KickoffWatcher::new(operator_data, self.config.protocol_paramset)?,
                        &mut context,
                    )
                    .await?,
                );
                if self.tracks(&machine) {
                    if !reset {
                        return Ok(());
                    }
                    self.replace_machine(machine, &context, dbtx).await?;
                } else {
                    self.add_machine(machine, &context, dbtx).await?;
                }
            }
            SystemEvent::NewGarbledChallenge { source_outpoint } => {
                if self.tracks_garbled_challenge(source_outpoint) {
                    return Ok(());
                }

                let record = self
                    .db
                    .get_garbled_setup_state(Some(dbtx), source_outpoint)
                    .await?
                    .ok_or_else(|| {
                        eyre::eyre!(
                            "NewGarbledChallenge referenced missing setup source {source_outpoint}"
                        )
                    })?;

                let mut context = self.new_request_context();
                let machine = StateMachine::new(
                    GarbledChallengeStateMachine::new(record, self.config.protocol_paramset)?,
                    &mut context,
                )
                .await?;

                self.add_machine(AnyMachine::GarbledChallenge(machine), &context, dbtx)
                    .await?;
            }
            SystemEvent::NewKickoffRequest {
                operator_xonly_pk,
                move_to_vault_txid,
                deposit_data,
            } => {
                self.handle_round_request(
                    dbtx,
                    operator_xonly_pk,
                    RoundEvent::NewKickoffRequest {
                        move_to_vault_txid,
                        deposit_data: Box::new(deposit_data),
                    },
                )
                .await?;
            }
            SystemEvent::EndRoundRequest { operator_xonly_pk } => {
                self.handle_round_request(dbtx, operator_xonly_pk, RoundEvent::EndRoundRequest)
                    .await?;
            }
        };

        Ok(())
    }

    /// Hands an event that did not come from a block to one operator's round machine.
    ///
    /// No block is read for it, so nothing on this path can depend on one.
    async fn handle_round_request(
        &mut self,
        dbtx: DatabaseTransaction<'_>,
        operator_xonly_pk: XOnlyPublicKey,
        event: RoundEvent,
    ) -> Result<(), BridgeError> {
        let index = self.find_round_machine(operator_xonly_pk).ok_or_else(|| {
            eyre::eyre!("{event:?} referenced unknown operator {operator_xonly_pk}")
        })?;

        let mut context = self.new_request_context();

        self.machines[index]
            .as_round_mut()
            .expect("index came from find_round_machine")
            .handle(&event, &mut context)
            .await?;

        self.save_machine(&self.machines[index], &context, dbtx)
            .await?;

        Ok(())
    }
}
