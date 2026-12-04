# Clementine Contracts

Solidity contracts that production Clementine nodes use on Citrea.
`core/src/citrea/mod.rs` generates the Rust bindings from the ABIs in `out/` at
compile time, so changing `out/` changes production behavior.

The Citrea sources and `out/Bridge.sol/Bridge.json` are pinned to Citrea commit
`3394aa5fe` (PR #3352 on top of `8e902820f0ff116c5b4238864da64be3bd81e24d`, branch
`okko/bridge-migration`, `crates/evm/src/evm/system_contracts`). Each artifact's `metadata` records its
compiler settings and source hashes. Citrea did not rebuild `Bridge.json` after
whitespace-only edits to `src/Bridge.sol`, so its metadata hash is for the
`Bridge.sol` of commit `9014ebd4eb331f1cdd4480f96c484f92620f4668`. The bytecode
is the same for both. The `TransparentUpgradeableProxy` artifact uses different
settings from the others (Solidity `0.8.31`, EVM `osaka`, no `via_ir`).

- `src/Bridge.sol`: Citrea's bridge, predeployed in Citrea genesis. It sends
  cBTC for Bitcoin deposits that are proven against the light client and signed
  by the bridge signers, takes cBTC back for withdrawals that operators pay out
  on Bitcoin, and handles replacement deposits. It does not backfill
  `depositTxIdToIndex`, which the payout storage proof requires to equal the
  deposit index plus one. The Bridge deployed on signet, testnet4, and mainnet
  runs the Citrea implementation from commit
  `4a5ae8847428bc28526e34ae4c10b39c0c2eacb2`, which has no `depositTxIdToIndex`.
  After the upgrade, existing move txids read as not a deposit until
  `replaceDeposit` replaces them.
- `src/BitcoinLightClient.sol` and `src/interfaces/IBitcoinLightClient.sol`:
  Citrea system contract that stores Bitcoin block hashes and witness roots and
  verifies transaction inclusion. `Bridge.sol` imports it.
- `src/ClementineActors.sol`: Clementine's actor registry. It tracks candidate,
  active, and disabled operators and watchtowers, operator collateral outpoints,
  garbled-setup proofs, the bridge version, the security council, and the
  signing pause. It is deployed behind the `TransparentUpgradeableProxy` in
  `out/`.
- `lib/WitnessUtils.sol`: Bitcoin witness parsing and wtxid helpers used by
  `Bridge.sol` and `ClementineActors.sol`.
