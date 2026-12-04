//! Watchtower/operator garbled circuit setup.
//!
//! This module contains everything needed to run the interactive garbled
//! circuit setup between one operator and one watchtower, with the
//! aggregator relaying messages between the two:
//!
//! The operator garbles Argo instances for its own Groth16 proof and the
//! watchtower evaluates them. Argo releases a key only for an invalid proof, so
//! a watchtower that learns a hidden instance's key can spend a Disprove leaf.
//!
//! - [`protocol`]: the Argo cut-and-choose setup protocol itself (sessions,
//!   garbler, evaluator, contexts). Transport and storage free.
//! - [`schnorr_adaptor`]: BIP340 single-signer adaptor signatures.
//! - [`assert_signatures`]: the watchtower's Assert pre-signatures, the
//!   operator's completion of them, and the watchtower's extraction of the
//!   revealed proof labels.
//! - [`session::messages`]: the Borsh message set exchanged during setup. Domain types
//!   serialize directly (via [`codec`] field adapters); there are no mirror
//!   "wire" structs.
//! - [`session::transport`]: chunked framing of Borsh messages over the
//!   `WatchtowerSetup` gRPC stream.
//! - [`session::participant`]: shared participant runtime, handshake, status,
//!   and signature-exchange helpers.
//! - [`session::operator`] and [`session::watchtower`]: linear Steps 1-9
//!   lifecycles for each participant role.
//! - [`session::relay`]: the aggregator-side relay that pipes the two participant
//!   streams together and verifies the completed `CircuitGenerated` transaction.
//! - [`params`]: protocol parameters and Groth16 verifying-key/public-input
//!   derivation for a setup pair.
//!
//! ## Message flow
//!
//! ```text
//! Aggregator              Operator (garbler)           Watchtower (evaluator)
//!     | -- 1. Start --------> |                              |
//!     | -- 1. Start -------------------------------------->  |
//!     | -- 2. StatusRequest > |                              |
//!     | -- 2. StatusRequest ------------------------------>  |
//!     | <- 2. StatusResponse  |                              |
//!     | <- 2. StatusResponse ------------------------------  |
//!     |    (recovery: if only watchtower is Completed, aggregator sends Success -> operator)
//!     | -- 3. SourceCandidate>|                              |
//!     | <- 3. OperatorSourceProof                            |
//!     | -- 3. OperatorSourceProof ------------------------>  |
//!     | <- 3. WatchtowerSourceAck -------------------------  |
//!     | -- 3. WatchtowerSourceAck >                          |
//!     |                       | <-- 4. SetupKeys             |  Winternitz key, Assert adaptor key
//!     |                       | --- 5. Commitment -------->  |  Argo commitment (fixes burn seed)
//!     |                       | <-- 6a. Challenge            |  hidden instance ids
//!     |                       | --- 6b. Response --------->  |  opened instances, hidden instances
//!     |                       | <-- 7. AssertPreSignatures   |  one per Assert row and value
//!     |                       | --- 8. SetupSignatures --->  |  ordinary challenge-path signatures
//!     |                       | <-- 8. SetupSignatures ----  |
//!     |                       | --- 9. SourceSignature --->  |  after activating locally
//!     |                       | <-- 9. SourceSignature ----  |  after queueing CircuitGenerated
//!     | <- 9. Success ------- |                              |  structured CircuitGenerated proof
//! ```
//!
//! Peer-to-peer messages in Steps 4-9 are relayed transparently by the
//! aggregator without decoding signed payloads; the aggregator only decodes
//! and verifies the final `Success` message in Step 9 and never holds secrets.

pub(crate) mod assert_signatures;
pub(crate) mod circuit_generated;
pub(crate) mod codec;
pub(crate) mod db;
pub(crate) mod live_challenge;
pub(crate) mod params;
pub(crate) mod protocol;
pub(crate) mod schnorr_adaptor;
pub(crate) mod session;
pub(crate) mod setup_signatures;
pub(crate) mod state;

pub(crate) use assert_signatures::AssertPreSignatures;
pub(crate) use protocol::{Digest, SourceBoundGarbledSetup};
pub use session::orchestration::{GarbledSetupPairRunResult, GarbledSetupPairSuccess};
pub(crate) use setup_signatures::OrdinarySignatureShare;

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::params::garbled_setup_crypto_session_for_watchtower_key;
    use super::protocol::{
        GarbledSetupCryptoSession, GarbledSetupIdentity, SourceBoundGarbledSetup,
    };
    use crate::actor::Actor;
    use crate::config::protocol::REGTEST_PARAMSET;
    use crate::config::SecurityCouncil;
    use crate::protocol::ChallengePathBuildData;
    use bitcoin::hashes::Hash as _;
    use bitcoin::{OutPoint, Txid};
    use circuits_lib::common::groth16::Groth16VerificationKey;

    pub fn test_setup_entropy() -> super::state::PersistedSetupEntropy {
        super::state::PersistedSetupEntropy::from_bytes([42; 32])
    }

    pub fn test_setup_secret_root(
        actor: &Actor,
        source_outpoint: OutPoint,
    ) -> super::state::GarbledSetupSecretRoot {
        super::state::GarbledSetupSecretRoot::derive(
            &actor.keypair.secret_key(),
            &test_setup_entropy(),
            &source_outpoint,
        )
        .unwrap()
    }

    pub fn actor(seed: u8) -> Actor {
        Actor::new(
            bitcoin::secp256k1::SecretKey::from_slice(&[seed; 32]).unwrap(),
            bitcoin::Network::Regtest,
        )
    }

    fn setup_identity(operator: &Actor, watchtower: &Actor) -> GarbledSetupIdentity {
        GarbledSetupIdentity::new(
            REGTEST_PARAMSET.bridge_version,
            operator.xonly_pk,
            watchtower.xonly_pk,
            OutPoint::default(),
            SecurityCouncil::new(vec![operator.xonly_pk], 1).expect("valid security council"),
        )
    }

    pub fn source_bound_setup(operator: &Actor, watchtower: &Actor) -> SourceBoundGarbledSetup {
        let identity = setup_identity(operator, watchtower);
        identity.with_source(OutPoint {
            txid: Txid::from_byte_array([0u8; 32]),
            vout: 0,
        })
    }

    /// The watchtower's Winternitz key for `setup`, which CircuitGenerated commits to.
    pub fn watchtower_winternitz_pk(
        watchtower: &Actor,
        setup: &SourceBoundGarbledSetup,
    ) -> winternitz::PublicKey {
        let winternitz_path = crate::actor::WinternitzDerivationPath::for_challenge_path_source(
            setup.source_outpoint,
        );
        watchtower
            .derive_winternitz_pk(winternitz_path, &REGTEST_PARAMSET)
            .unwrap()
    }

    pub fn setup_session_context(
        operator: &Actor,
        watchtower: &Actor,
    ) -> GarbledSetupCryptoSession {
        let setup = source_bound_setup(operator, watchtower);
        let winternitz_pk = watchtower_winternitz_pk(watchtower, &setup);
        garbled_setup_crypto_session_for_watchtower_key(
            &setup.identity,
            &REGTEST_PARAMSET,
            Groth16VerificationKey::DevForTesting,
            &winternitz_pk,
        )
        .unwrap()
    }

    /// A complete regtest challenge path with the watchtower key as Assert adaptor key, one
    /// hidden instance, and a fixed burn seed.
    pub fn setup_challenge_path(operator: &Actor, watchtower: &Actor) -> ChallengePathBuildData {
        let setup = source_bound_setup(operator, watchtower);
        let winternitz_pk = watchtower_winternitz_pk(watchtower, &setup);
        setup.identity.to_challenge_path_build_data(
            setup.source_utxo(&REGTEST_PARAMSET),
            winternitz_pk,
            Some(watchtower.xonly_pk),
            vec![[1u8; 20]],
            Some([2u8; 32]),
        )
    }
}
