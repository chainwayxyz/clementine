use async_trait::async_trait;
use clementine_errors::{BridgeError, ErrorExt, StateMachineError};

use super::chain::ChainView;
use super::context::StateContext;
use super::matcher::MatcherMap;

/// Result of handling one event.
///
/// Deferring to a superstate is an explicit method call in the handler, not a
/// traversal of a `Super` variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome<S> {
    Handled,
    Transition(S),
}

/// Implemented by each machine's data struct (`RoundStateMachine`,
/// `GarbledChallengeStateMachine`). Handlers are methods on the data struct
/// and keep using `self`.
///
/// Everything that every machine does the same way lives in [`StateMachine`]:
/// dropping the matchers of a consumed event, the transition log, and the error
/// context.
#[async_trait]
pub trait StateMachineCore: Sized + Send {
    type State: Clone
        + std::fmt::Debug
        + PartialEq
        + serde::Serialize
        + serde::de::DeserializeOwned
        + Send
        + Sync;
    type Event: Clone + Eq + std::fmt::Debug + Send + Sync;

    /// Identifies this kind of machine in the `state_machines` table.
    const MACHINE_TYPE: &'static str;

    fn initial_state() -> Self::State;

    /// Identifies this machine among the others of its kind in the `state_machines` table.
    fn machine_key(&self) -> String;

    /// Identifies this machine in logs and errors, for example
    /// "round state machine for operator <xonly pk>".
    fn describe(&self) -> String;

    /// What this machine watches for. Handlers and entry actions maintain these;
    /// [`StateMachine::handle`] drops the ones a handled event came from.
    fn matchers(&self) -> &MatcherMap<Self::Event>;

    fn matchers_mut(&mut self) -> &mut MatcherMap<Self::Event>;

    /// Calls the handler for the current leaf state.
    async fn dispatch(
        &mut self,
        state: &mut Self::State,
        event: &Self::Event,
        ctx: &mut StateContext,
    ) -> Result<Outcome<Self::State>, BridgeError>;

    /// Runs the target leaf's entry action. States without an entry action
    /// return `Ok(())`.
    async fn entry(
        &mut self,
        _state: &Self::State,
        _ctx: &mut StateContext,
    ) -> Result<(), BridgeError> {
        Ok(())
    }

    /// A state only receives events it registered a matcher for, so an event no
    /// handler arm accepts means the matchers and the handlers disagree.
    fn unhandled(&self, event: &Self::Event) -> BridgeError {
        StateMachineError::UnhandledEvent(format!("{event:?}")).into()
    }

    /// Events this machine's matchers produce for `view`.
    fn match_chain(&self, view: &ChainView) -> Vec<Self::Event> {
        self.matchers().match_chain(view)
    }
}

/// Wraps a [`StateMachineCore`] and keeps the current state as a sibling field
/// so handlers can borrow state-local storage and `self` together.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(bound(
    serialize = "M: serde::Serialize, M::State: serde::Serialize",
    deserialize = "M: serde::de::DeserializeOwned, M::State: serde::de::DeserializeOwned"
))]
pub struct StateMachine<M: StateMachineCore> {
    inner: M,
    state: M::State,
    /// Progress for metrics and persistence, not a scan-from cursor.
    ///
    /// `advance_machines` always resolves watched outpoints through the current
    /// finalized height; it does not iterate `scanned_through + 1`. A fresh
    /// machine stores `0` until the first successful pass writes that height.
    #[serde(skip)]
    scanned_through: u32,
}

impl<M: StateMachineCore> StateMachine<M> {
    /// Fresh machine with no scan progress: runs the initial state's entry action.
    pub async fn new(inner: M, ctx: &mut StateContext) -> Result<Self, BridgeError> {
        let mut machine = Self {
            inner,
            state: M::initial_state(),
            scanned_through: 0,
        };
        machine.run_entry(ctx).await?;
        Ok(machine)
    }

    /// Rebuilds a machine from its stored snapshot and stored progress.
    pub fn from_snapshot(state_json: &str, scanned_through: u32) -> Result<Self, serde_json::Error>
    where
        M: serde::de::DeserializeOwned,
    {
        let mut machine: Self = serde_json::from_str(state_json)?;
        machine.scanned_through = scanned_through;
        Ok(machine)
    }

    pub fn scanned_through(&self) -> u32 {
        self.scanned_through
    }

    pub fn set_scanned_through(&mut self, scanned_through: u32) {
        self.scanned_through = scanned_through;
    }

    /// Whether any block can still produce an event for this machine.
    pub fn is_idle(&self) -> bool {
        self.inner.matchers().is_empty()
    }

    /// Outpoints this machine currently watches.
    pub fn watched_outpoints(&self) -> Vec<bitcoin::OutPoint> {
        self.inner.matchers().watched_outpoints().collect()
    }

    /// Applies the earliest event this machine has in `view`, and says whether there was one.
    pub async fn apply_next_event(
        &mut self,
        view: &ChainView,
        context: &mut StateContext,
    ) -> Result<bool, BridgeError> {
        let Some((point, matcher)) = self.inner.matchers().earliest_match(view) else {
            return Ok(false);
        };
        let events = self.inner.matchers().events_for(&matcher);
        let spend = match &matcher {
            super::matcher::Matcher::UtxoSpent { outpoint, .. } => {
                let Some(spend) = view.spend(outpoint) else {
                    return Err(eyre::eyre!(
                        "matched spend for {outpoint} missing from chain view"
                    )
                    .into());
                };
                Some((*outpoint, spend.clone()))
            }
            super::matcher::Matcher::BlockHeight(_) => None,
        };
        context.set_event(point.height(), spend);
        for event in &events {
            self.handle(event, context).await?;
        }
        Ok(true)
    }

    /// Applies one event: drops the matchers that produced it, runs the current
    /// state's handler, and on a transition swaps the state and runs the new
    /// state's entry action.
    pub async fn handle(
        &mut self,
        event: &M::Event,
        ctx: &mut StateContext,
    ) -> Result<(), BridgeError> {
        tracing::trace!(
            machine = %self.inner.describe(),
            state = ?self.state,
            ?event,
            "Dispatching event"
        );
        self.inner.matchers_mut().remove_events(event);

        let outcome = match self.inner.dispatch(&mut self.state, event, ctx).await {
            Ok(outcome) => outcome,
            Err(error) => return Err(self.wrap_error(error, Some(event))),
        };

        if let Outcome::Transition(next) = outcome {
            tracing::trace!(
                machine = %self.inner.describe(),
                from = ?self.state,
                to = ?next,
                "Transitioning"
            );
            self.state = next;
            self.run_entry(ctx).await?;
        }
        Ok(())
    }

    pub fn state(&self) -> &M::State {
        &self.state
    }

    async fn run_entry(&mut self, ctx: &mut StateContext) -> Result<(), BridgeError> {
        match self.inner.entry(&self.state, ctx).await {
            Ok(()) => Ok(()),
            Err(error) => Err(self.wrap_error(error, None)),
        }
    }

    /// Names the machine, its state, and the event being handled, so handlers do
    /// not repeat that context on every error.
    fn wrap_error(&self, error: BridgeError, event: Option<&M::Event>) -> BridgeError {
        let context = match event {
            Some(event) => format!(
                "Error in {} in state {:?} handling {event:?}",
                self.inner.describe(),
                self.state
            ),
            None => format!(
                "Error in {} in state {:?}",
                self.inner.describe(),
                self.state
            ),
        };
        error.into_eyre().wrap_err(context).into()
    }
}

impl<M: StateMachineCore> std::ops::Deref for StateMachine<M> {
    type Target = M;
    fn deref(&self) -> &M {
        &self.inner
    }
}

#[cfg(test)]
impl<M: StateMachineCore> std::ops::DerefMut for StateMachine<M> {
    fn deref_mut(&mut self) -> &mut M {
        &mut self.inner
    }
}

#[cfg(test)]
impl<M: StateMachineCore> StateMachine<M> {
    pub(crate) fn from_inner(inner: M, state: M::State) -> Self {
        Self {
            inner,
            state,
            scanned_through: 0,
        }
    }
}
