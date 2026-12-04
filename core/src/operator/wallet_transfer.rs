use crate::actor::Actor;
use crate::protocol::custom::{
    builder, current_tx, input as custom_input, CustomSpendableTxIn, CustomUnspentTxOut,
};
use bitcoin::{OutPoint, Transaction, TxOut, Weight};
use clementine_errors::BridgeError;
use std::sync::Arc;
use tx_builder::spec::SpendSpec;

pub(crate) fn build_signed_wallet_transfer_tx(
    signers: &[&Actor],
    inputs: &[(OutPoint, TxOut)],
    output_txout: TxOut,
    network: bitcoin::Network,
) -> Result<(Transaction, Weight), BridgeError> {
    let mut txbuilder = builder(0).with_version(bitcoin::transaction::Version::TWO);

    for (idx, (outpoint, txout)) in inputs.iter().enumerate() {
        let signer = signers
            .iter()
            .find(|signer| signer.address.script_pubkey() == txout.script_pubkey)
            .ok_or_else(|| {
                eyre::eyre!("Outpoint {outpoint} is not controlled by an allowed wallet signer")
            })?;
        let (_, spendinfo) =
            tx_builder::output::create_taproot_address(&[], Some(signer.xonly_pk), network);
        txbuilder = txbuilder.add_input(
            custom_input(idx),
            CustomSpendableTxIn::new(*outpoint, txout.clone(), vec![], Some(Arc::new(spendinfo))),
            bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            SpendSpec::key_spend(bitcoin::TapSighashType::Default),
        );
    }

    let mut txhandler = txbuilder
        .add_output(
            crate::protocol::custom::output(0),
            CustomUnspentTxOut::from_partial(output_txout),
        )
        .finalize();
    for signer in signers {
        signer.sign_schnorr(&mut txhandler, None)?;
    }

    Ok((
        current_tx(&txhandler).clone(),
        current_tx(&txhandler).weight(),
    ))
}
