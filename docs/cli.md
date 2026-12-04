# clementine-cli

`clementine-cli` calls your node's gRPC methods. It is in the Docker image at
`/clementine-cli` and in each [release](https://github.com/chainwayxyz/clementine/releases)
as `clementine-cli-<TAG>-linux-amd64`. Run `clementine-cli --help` to list the
commands.

## On the node's machine

Run the CLI with the node's environment. It then authenticates with the node's
own key, so it needs no other setup.

With Docker:

```sh
docker exec <container> /clementine-cli node get-current-status
```

Without Docker, give the CLI the node's environment variables. For example,
from an env file in shell syntax:

```sh
set -a; . /path/to/node.env; set +a
clementine-cli node get-current-status
```

The CLI calls `https://127.0.0.1:$PORT`. If the node's `HOST` is not `0.0.0.0`
or `127.0.0.1`, add `--node-url https://<HOST>:<PORT>`.

## From another machine

Use a separate key, not a copy of the node's `SECRET_KEY`. The node's key then
stays on its machine, and you can revoke the CLI's key by removing it from
`ALLOWLIST_KEYS`.

1. On the CLI's machine, generate a key with
   [`scripts/generate-secret-key.sh`](../scripts/generate-secret-key.sh), which
   needs `openssl`. It prints `SECRET_KEY` and `XONLY_PK`. Keep `SECRET_KEY` on
   the CLI's machine only.
2. In the node's environment, add `XONLY_PK` to `ALLOWLIST_KEYS`, for example
   `ALLOWLIST_KEYS=<XONLY_PK>`. Separate keys with commas.
3. Restart the node. It reads `ALLOWLIST_KEYS` only at startup. If using
   Docker, recreate the container, for example with `docker compose up -d`.
4. Get the node's x-only key: run `clementine-cli node get-xonly-pk` on the
   node's machine, or find `<Role> x-only public key: <key>` in its startup log.
5. On the CLI's machine, run the CLI with `SECRET_KEY` set to the `SECRET_KEY`
   from step 1, not the node's. The node's gRPC port must be reachable from the
   CLI's machine.

   ```sh
   SECRET_KEY=<SECRET_KEY from step 1> clementine-cli node \
     --node-url https://<node host>:<PORT> \
     --node-xonly-pk <node x-only key from step 4> \
     get-current-status
   ```

## Other options

- `--any-node` is for calling a node on another machine whose x-only key you do
  not know yet, for example to learn it with `node get-xonly-pk`. The CLI then
  checks that the node's TLS certificate proves an x-only key, but not which
  one, so another server at that URL can pass as the node.
- `clementine-cli proxy` is for clients that cannot use Clementine's TLS. It
  serves plaintext gRPC on `--listen` (default `127.0.0.1:17100`) and forwards
  each call to the node as `SECRET_KEY`. For `SECRET_KEY`, prefer a key set up
  as in [From another machine](#from-another-machine) over the node's own key.
  Anyone who can reach the listen address calls the node as that key, so keep it
  on loopback.

  ```sh
  SECRET_KEY=<SECRET_KEY> clementine-cli proxy \
    --node-url https://<node host>:<PORT> --node-xonly-pk <node x-only key>
  ```
