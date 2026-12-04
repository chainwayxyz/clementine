#![no_main]
sp1_zkvm::entrypoint!(main);

fn main() {
    circuits_lib::watchtower_kickoff_claim::watchtower_kickoff_claim_circuit(
        &circuits_lib::common::zkvm::SP1Guest,
    );
}
