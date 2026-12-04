use crate::config::BridgeConfig;
use crate::states::Duty;
use bitcoin::{OutPoint, Transaction};
use clementine_errors::BridgeError;
use clementine_extended_rpc::{ConfirmedSpend, ExtendedBitcoinRpc};

/// Context for the state machine.
///
/// It holds no database handle, so a handler can only reach the outside world through the chain
/// and through the duties it queues here. The caller writes those duties in the same transaction
/// as the state they came from.
#[derive(Debug)]
pub struct StateContext {
    /// Set only for an event that came from the chain.
    event: Option<ChainEvent>,
    pub config: BridgeConfig,
    pub rpc: ExtendedBitcoinRpc,
    /// Duties the machines queued while handling this event, in the order they were queued.
    duties: Vec<Duty>,
}

/// Where an event happened and what produced it.
///
/// Every event comes from one matcher, so at most one spend is relevant to it.
#[derive(Debug)]
struct ChainEvent {
    /// Height of the block that produced the event. A `BlockHeight` matcher uses the height it
    /// waited for.
    height: u32,
    /// The spend the event came from. `None` for a `BlockHeight` event.
    spend: Option<(OutPoint, ConfirmedSpend)>,
}

impl StateContext {
    /// Context for an event that did not come from the chain, such as a queued operator request.
    pub fn for_request(config: BridgeConfig, rpc: ExtendedBitcoinRpc) -> Self {
        Self {
            event: None,
            config,
            rpc,
            duties: Vec::new(),
        }
    }

    /// Height of the event being handled.
    pub fn height(&self) -> Result<u32, BridgeError> {
        self.event
            .as_ref()
            .map(|event| event.height)
            .ok_or_else(|| {
                eyre::eyre!("A state machine read the chain while handling an event that had none")
                    .into()
            })
    }

    /// The transaction that spent a watched outpoint at or before the event height.
    ///
    /// Absence is an error, because the caller is handling the event that spend produced.
    pub fn spending_tx(&self, outpoint: &OutPoint) -> Result<&Transaction, BridgeError> {
        let Some(event) = self.event.as_ref() else {
            return Err(eyre::eyre!(
                "A state machine read a spend while handling an event that had none"
            )
            .into());
        };
        match event.spend.as_ref() {
            Some((spent, spend)) if spent == outpoint => Ok(spend.tx()),
            Some((spent, _)) => Err(eyre::eyre!(
                "A handler asked for the spender of {outpoint} while applying the spend of {spent}"
            )
            .into()),
            None => Err(eyre::eyre!(
                "A handler asked for the spender of {outpoint} while applying a height event"
            )
            .into()),
        }
    }

    /// Records the chain site of the event about to be applied.
    pub(crate) fn set_event(&mut self, height: u32, spend: Option<(OutPoint, ConfirmedSpend)>) {
        self.event = Some(ChainEvent { height, spend });
    }

    /// Queues a duty to be written with the state that produced it.
    pub fn dispatch_duty(&mut self, duty: Duty) {
        self.duties.push(duty);
    }

    /// The duties queued so far, for the caller to write.
    pub fn duties(&self) -> &[Duty] {
        &self.duties
    }
}
