# SP1

Clementine proves its circuits with SP1 6.10.0. Each Bitcoin network has three guests in
`sp1-circuits`: header chain, watchtower kickoff claim and operator kickoff challenge.

## Proofs

Header chain proofs are compressed SP1 proofs. Guests verify them with SP1 recursion
(`verify_sp1_proof`, through `ZkvmGuest::verify`): the header chain guest verifies its
previous proof, and the other two guests verify the proof of the chain they use. The host
passes these proofs to the prover after the guest input, in the order the guest verifies
them. SP1 requires them to be exactly the proofs that the guest verifies.

The watchtower kickoff claim and the operator kickoff challenge are proven as Groth16 proofs.
A watchtower commits its 128-byte compressed proof on Bitcoin. The operator kickoff challenge
guest verifies it with `sp1_verifier`, which uses SP1's BN254 precompiles. The operator's proof
is checked by the garbled circuits.

Citrea's light client proof is a compressed SP1 proof, or a mock receipt on networks other
than mainnet. The operator kickoff challenge guest verifies a compressed one with recursion,
like a header chain proof. For a mock receipt, the host sets
`GuestVerificationMode::SkipForTesting` and passes no proof, so test networks can be proven
for real with mock Citrea proofs. A mainnet guest panics on `SkipForTesting`, and the host
rejects mock receipts on mainnet. `circuits_lib::common::receipt::Receipt` has the Borsh
layout of Citrea's SP1 proof envelope.

## Program keys

An SP1 program key has two forms. Recursion takes `vk.hash_u32()`, eight 31-bit words, which
is also the header chain circuit's `method_id`, the program of a mock receipt and Citrea's
`light_client_proof_method_id`. Groth16 proofs take `vk.bytes32()`, the words
packed into one BN254 scalar. `scripts/build_sp1_guests.py` generates both into
`circuits-lib/src/generated`, with Citrea's light client keys. A guest must not embed its own
key, so the operator kickoff challenge keys are included only by the host.

## Groth16 keys

SP1's Groth16 proofs have five public inputs: the program key, the SHA-256 digest of the
public values, the exit code, the root of SP1's recursion keys and a nonce. Clementine fixes
the exit code and the nonce to zero and the root to the one of SP1 6.10.0. The garbled setup
folds all five inputs, for the operator's expected output, into the verifying key.

`SP1_PROVER=mock` produces no Groth16 proofs. Instead, the host proves the same public inputs
with a deterministic development key (`bridge_circuit_host::dev_groth16`). These proofs do
not prove execution. A watchtower claim proof names the key it verifies under, and a mainnet
guest accepts only SP1's production key.

## Proving backends

`SP1_PROVER` selects the backend. It defaults to `network`:

- `network` proves on Succinct's prover network with `NETWORK_PRIVATE_KEY`.
  `SP1_NETWORK_TIMEOUT_SECS` (default `1800`) is the deadline of each network proof request. The
  host waits on a request until the network settles it, for at most 5 minutes past that
  deadline. If a prover takes a request and does not deliver it, the host submits the request
  once more, open only to the network's high-availability provers. One proof can therefore
  take about 2 × (`SP1_NETWORK_TIMEOUT_SECS` + 5 minutes). Watchtower and operator proofs run as
  duties, and a node runs one duty at a time, so its other duties wait meanwhile. Keep this
  well inside the slack of about 12 hours in the watchtower's races (`docs/timelocks.md`,
  "Slack in the normal case").
- `cpu` proves locally. It logs a warning for each proof, because large proofs can run out
  of memory.
- `mock` only executes the guests and does not check their recursion proofs. Mainnet
  configuration rejects it.

### Guest execution

Every backend executes the guest locally: `cpu` while proving, `network` in SDK simulation,
and `mock` instead of proving. On x86_64, SP1 6.10 uses its native executor by default. It
compiles the guest to machine code, runs it in a child process and keeps guest memory and
execution traces in `/dev/shm`. Docker and Podman give containers a 64 MiB `/dev/shm` by
default. There, executing the v0.7 bridge guest with one full Groth16 watchtower check crashed
with SIGBUS.

Each container platform configures the `/dev/shm` size in its own way, so the native executor
would require platform-specific deployment configuration. To let the Clementine image run
without it, Clementine enables the `sp1-sdk` feature `profiling` only to select SP1's portable
executor instead. It is a Rust interpreter that runs in Clementine's process and does not use
`/dev/shm`. The executor is not part of proof verification. Other effects of the feature:

- Guest memory is now part of Clementine's own process memory. Both executors stop the guest
  at `MEMORY_LIMIT` (24 GiB by default), but they measure different things. The native
  executor measures the memory of its child process. The portable executor counts only the
  memory that the guest itself uses.
- `TRACE_FILE` makes SP1 write a Gecko profile of guest execution, so Clementine does not
  start when it is set.

## Building

Install `cargo-prove` 6.10.0 and Docker, then run:

```sh
python3 scripts/build_sp1_guests.py [--citrea DIR] [--guest GUEST ...]
```

The script builds every guest with `cargo prove build --docker` in the SP1 image pinned by
digest, in dependency order, because each guest embeds the program keys of the guests it
verifies. `cargo prove build --docker` does not forward environment variables, so the script
passes `BITCOIN_NETWORK` to rustc with `--env-set`. It records each ELF's checksum and program
key in `sp1-circuits/elfs/manifest.json` and regenerates the key files. `--citrea DIR` records
the program keys of Citrea's light client ELFs (`<network>-light-client.elf`). Commit the
manifest, the key files and the ELFs together. The Circuit Check workflow rebuilds all guests
and fails if they differ.

The guest workspaces patch crypto crates with SP1's precompile patches.
`scripts/check-sp1-patches.py` fails if a supported crypto dependency loses its patch.

## Citrea

Citrea and Clementine must use the same SP1 version and light client program keys. Citrea e2e
tests run the Docker image pinned by `CITREA_E2E_DOCKER_IMAGE` in `core/src/test/mod.rs`.
