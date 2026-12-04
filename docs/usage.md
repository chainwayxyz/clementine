# Usage

Clementine provides a single binary, that can act as 4 different actors
services:

- Signer (We sometimes call this as signer)
- Watchtower
- Operator
- Aggregator

These services communicate via gRPC and use PostgreSQL.

Each actor service is separate and requires a different database. Actor services
are:

- Operator entity
  - Runs an operator service for fronting withdrawals.
- Signer entity
  - Runs a signer service for signing deposits and optimistic payouts.
- Watchtower entity
  - Runs a watchtower service for ensuring operators are truthful.
- Aggregator entity
  - Runs an aggregator service for coordinating between different actors.

## Prerequisites

Before compiling Clementine:

1. Install Rust: [rustup.rs](https://rustup.rs/)
2. If on Ubuntu, install these packages:

   ```sh
   sudo apt install build-essential libssl-dev pkg-config
   ```

Before running Clementine:

1. Install and configure a Bitcoin Core v31.0+ node with `-txindex=1 -txospenderindex=1` (on
   v32+, also add `-rpcmaxconnections=100` to raise its 16-connection default).
2. Install and configure PostgreSQL. Using docker:

   ```sh
   docker run --name clementine-test-db \
   -e POSTGRES_USER=clementine \
   -e POSTGRES_PASSWORD=clementine \
   -e POSTGRES_DB=clementine \
   -p 5432:5432 \
   --restart always \
   -d postgres:15 \
   bash -c "exec docker-entrypoint.sh postgres -c 'max_connections=1000'"
   ```

3. Select the SP1 prover with `SP1_PROVER`, which defaults to `network`: `network` for
   Succinct's prover network with `NETWORK_PRIVATE_KEY`, `cpu` to prove locally, or
   `mock` to execute the guests without proving them, which tests use. Mainnet does
   not allow `mock`.

   ```sh
   export SP1_PROVER=mock
   ```

Clementine builds with the checked-in guest ELFs. Rebuilding them needs SP1 and
Docker; see [SP1](sp1.md).

## Configure Clementine

Actor configuration is loaded from environment variables. The `.env.example`
file can be taken as a reference.

Protocol parameters are embedded per supported network and selected by `NETWORK`
(`regtest`, `bitcoin`/`mainnet`, `testnet4`, or `devnet`/`signet`).

`FINALITY_DEPTH` is not a protocol parameter: each node sets its own. It is the
number of confirmations after which the node treats a block as final, and it
must stay below the network's `max_confirmation_delay` (72 blocks on mainnet).
The node then has the rest of that delay to confirm its answers, so a deeper
depth protects the node against deeper reorgs but leaves it less time to
confirm. See [Timelocks](timelocks.md).

## RPC Authentication

Clementine secures gRPC with mutual TLS keyed by actor keys, with no certificate
authority or certificate files. Each server and client generates a fresh TLS key
at startup, in a self-signed certificate that carries a BIP340 signature by its
`SECRET_KEY` over that TLS key. A TLS handshake therefore proves which actor key
each side holds. Your server identifies a caller by that key, never by anything
in the request, and the key decides which methods the caller may call:

| Caller         | Key it proves                                  | May call                      |
| -------------- | ---------------------------------------------- | ----------------------------- |
| you            | your `SECRET_KEY` or a key in `ALLOWLIST_KEYS` | every method                  |
| the aggregator | `AGGREGATOR_XONLY_PK`                          | everything except `Internal*` |
| another entity | a signer, operator or watchtower key on-chain  | only `SendDepositSignatures`  |

Keys in no row are refused during the TLS handshake. The on-chain keys are the
Bridge contract's signers and every operator and watchtower the ClementineActors
contract has known. They are read at startup and every 5 minutes after that, so
a newly registered entity can be refused for up to 5 minutes, as a caller or as a
server. If a read fails, the keys read last stay in use. A key that leaves the
on-chain keys can keep its open connections and resume its earlier TLS
sessions, but its calls are refused with `PERMISSION_DENIED`.

Most methods admit the aggregator, because it drives the bridge protocol. The
`Internal*` methods, which move your funds and end your rounds, admit your own
key only. `SendDepositSignatures` is the single method another entity may call,
which is how an operator collects its deposit signatures from each signer.

Clients authenticate servers the same way. An operator accepts only
`AGGREGATOR_XONLY_PK` at `AGGREGATOR_ENDPOINT`, and the aggregator and operators
accept only the key pinned for each signer, operator and watchtower endpoint
(`xonly_pk@endpoint`). The aggregator does not read `AGGREGATOR_XONLY_PK`,
because its key is its own `SECRET_KEY`.

`ALLOWLIST_KEYS` is a comma-separated list of x-only keys that your server admits
as you, such as the keys of the `clementine-cli` instances you run.

### clementine-cli

See [clementine-cli](cli.md).

### Registering a New Entity

Every node prints and logs its x-only public key when it starts. An operator also
prints its collateral address and its payout wallet and reimbursement address,
which needs UTXOs of exactly the bridge amount. The owner of a new signer,
operator or watchtower gives the key, the gRPC URL of the node and, for an
operator, its `OPERATOR_COLLATERAL_FUNDING_OUTPOINT` to the bridge maintainers
over a channel they already trust.

### Rate Limiting

Calls from another entity are limited to `GRPC_RATELIMIT_OTHER_PER_MIN` requests
per minute per key, and refused with `RESOURCE_EXHAUSTED` once that is spent
rather than queued behind one another. Neither the aggregator nor your own key
is budgeted: they drive work the rest of the bridge is waiting on, so refusing
them would stall a deposit rather than protect you from anything.

Another entity may make only one call per connection.

## Starting a Server

Clementine is designed to be run multiple times for every actor that an entity
requires. An actor's server can be started using its corresponding argument.
Please follow instruction steps before trying to start a server.

### Compiling Manually

```sh
# Build the binary
cargo build --release

# Run with environment variables
./target/release/clementine-core signer
./target/release/clementine-core watchtower
./target/release/clementine-core operator
./target/release/clementine-core aggregator
```

A server's log level can be specified with `--verbose` flag:

```sh
./target/release/clementine-core operator --verbose 5 # Logs everything
```

Setting `RUST_LIB_BACKTRACE` to `full` will enable full backtraces for errors

```sh
RUST_LIB_BACKTRACE=full ./target/release/clementine-core operator
```

For more information, use `--help` flag:

```sh
./target/release/clementine-core --help
```

### Using Docker

A docker image is provided in
[Docker Hub](https://hub.docker.com/r/chainwayxyz/clementine). It can also be
locally built with:

```bash
docker build --platform linux/amd64 -f scripts/docker/Dockerfile -t clementine:latest .
```

### Reproducible Builds

Release binaries and the Docker image are built with `scripts/docker/Dockerfile`,
whose base images are pinned by digest and `protoc` by checksum. The release workflow builds them twice
on separate runners and fails if the binaries or the image digests differ. A
scheduled job also rebuilds the latest release every three days and compares it
with the release's `SHA256SUMS.txt` and `IMAGE_DIGEST.txt`. To verify a release,
rebuild it from a clean git checkout of the release tag:

```bash
git checkout <TAG>
docker buildx build --platform linux/amd64 -f scripts/docker/Dockerfile --target binaries --output type=local,dest=dist .
sha256sum dist/clementine-core dist/clementine-cli
```

Compare the hash values with `SHA256SUMS.txt` from the release, which lists the
binaries as `clementine-core-<TAG>-linux-amd64` and
`clementine-cli-<TAG>-linux-amd64`. On other architectures, such as Apple
Silicon, Docker emulates amd64 and the build is much slower.

The build embeds the commit from `.git`, so build from a git checkout, not a
source archive, and without local changes.

To verify the Docker image, package the binaries in `dist` with
`scripts/docker/build-image.sh`, which pins the BuildKit version, fixes the
timestamps to the commit time, and prints the image digest. It needs `jq`.

```bash
scripts/docker/build-image.sh type=image,push=false
docker buildx imagetools inspect chainwayxyz/clementine:<TAG> --format '{{json .Manifest}}' | jq -r .digest
```

Both digests must match `IMAGE_DIGEST.txt` from the release. Releases without
`IMAGE_DIGEST.txt` predate reproducible images.

## Running Tests

To run all tests:

```sh
cargo test --all-features
```

Also, due to the test directory hierarchy, unit and integration tests can be
run separately:

```sh
cargo test_unit
cargo test_integration
```

## Helper Scripts

There are handful amount of scripts in [scripts/](../scripts/) directory. Most of
them are for testing but still can be used for setting up the environment. They
can change quite frequently. So, please check for useful ones.

Each script should have a name and comment inside that explain its purpose.

## Debugging Tokio Tasks (`tokio-console`)

To debug tokio tasks, you can uncomment the `console-subscriber` dependency in `Cargo.toml` and the `console_subscriber::init();` line in `src/utils.rs`. Then, rebuild the project with `cargo build_console` which is an alias defined with the necessary flags.

```sh
cargo build_console
```

After running Clementine, you can access the console by running the following command:

```sh
tokio-console
```
