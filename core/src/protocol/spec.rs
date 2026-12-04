use crate::protocol::ids::{Input, Leaf, Output, TransactionType};
use bitcoin::Sequence;
use tx_builder::spec::SpendSpec as RuntimeSpendSpec;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ExternalInput {
    DepositOutpoint,
    WithdrawalUtxo,
    OperatorCollateral,
    OperatorPayoutLiquidity,
    ChallengePathSource,
}

pub type SpendSpec = RuntimeSpendSpec<Leaf>;

/// The shape of one protocol transaction: its version, lock time and ordered inputs and outputs.
#[derive(Debug, Clone)]
pub struct TxSpec<I = Input, O = Output> {
    pub version: bitcoin::transaction::Version,
    pub lock_time: bitcoin::absolute::LockTime,
    pub inputs: Vec<I>,
    pub outputs: Vec<O>,
}

impl<I, O> TxSpec<I, O> {
    pub fn new(
        version: bitcoin::transaction::Version,
        lock_time: bitcoin::absolute::LockTime,
        inputs: Vec<I>,
        outputs: Vec<O>,
    ) -> Self {
        Self {
            version,
            lock_time,
            inputs,
            outputs,
        }
    }
}

impl<I, O: PartialEq> TxSpec<I, O> {
    pub fn output_index(&self, output: &O) -> Option<usize> {
        self.outputs
            .iter()
            .position(|candidate| candidate == output)
    }
}

#[derive(Debug, Clone)]
pub enum InputSource {
    ParentOutput {
        tx_type: TransactionType,
        vout: Output,
    },
    External(ExternalInput),
}

#[derive(Debug, Clone)]
pub struct InputSpec {
    pub source: InputSource,
    pub spend: SpendSpec,
    pub sequence: Sequence,
}

/// An input whose source and sequence are set, waiting for its spend path.
#[derive(Debug, Clone)]
pub struct InputSpecBuilder {
    source: InputSource,
    sequence: Sequence,
}

impl InputSpec {
    pub fn parent(
        tx_type: TransactionType,
        vout: impl Into<Output>,
        sequence: Sequence,
    ) -> InputSpecBuilder {
        InputSpecBuilder {
            source: InputSource::ParentOutput {
                tx_type,
                vout: vout.into(),
            },
            sequence,
        }
    }

    pub fn external(external: impl Into<ExternalInput>, sequence: Sequence) -> InputSpecBuilder {
        InputSpecBuilder {
            source: InputSource::External(external.into()),
            sequence,
        }
    }
}

impl InputSpecBuilder {
    pub fn key_path(self, sighash_type: bitcoin::TapSighashType) -> InputSpec {
        self.with_spend(SpendSpec::key_spend(sighash_type))
    }

    pub fn leaf(self, leaf: impl Into<Leaf>, sighash_type: bitcoin::TapSighashType) -> InputSpec {
        self.with_spend(SpendSpec::named_leaf(leaf, sighash_type))
    }

    fn with_spend(self, spend: SpendSpec) -> InputSpec {
        InputSpec {
            source: self.source,
            spend,
            sequence: self.sequence,
        }
    }
}
