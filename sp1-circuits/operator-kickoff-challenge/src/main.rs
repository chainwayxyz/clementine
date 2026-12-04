#![no_main]
sp1_zkvm::entrypoint!(main);

fn main() {
    circuits_lib::operator_kickoff_challenge::operator_kickoff_challenge_circuit(
        &circuits_lib::common::zkvm::SP1Guest,
    );
}
