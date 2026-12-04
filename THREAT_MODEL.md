# Clementine Threat Model

## Scope

Clementine is Citrea's Bitcoin two-way peg. This repository contains the aggregator, signer, operator and watchtower services (gRPC and PostgreSQL), the transaction sender, the SP1 circuits and the Bitcoin transaction graph. Everything in this repository is in scope, including the ClementineActors contract and the vendored garbling crate. Citrea's Bridge contract is in scope too. How Clementine selects, pins, builds and uses dependencies is in scope, including whether checked-in circuit ELFs, program keys and contract artifacts are reproducible from their sources. Mainnet is the security target.

Assets are users' deposited BTC (before and after it moves to the vault), operators' funds and collateral, fee wallets, and all keys and setup secrets.

## Trust model

Deposited BTC cannot be stolen while at least one signer and one watchtower are honest. Withdrawals keep being paid while the aggregator, the holder of the withdrawal verification key (`aggregator_verification_address`) and at least one operator are honest, because operators get withdrawal requests through the aggregator. Every other actor can be malicious, and all malicious actors can collude. This includes the aggregator, which is never assumed honest for safety, and it is accepted that the aggregator can DoS all actors. Depositors, withdrawers and anyone else on Bitcoin, Citrea or the network can also be malicious and can collude with them.

Trusted (honest, not bug-free):

- The Bitcoin Core RPC of every honest actor.
- The Citrea RPC of each honest signer.
- Each actor's own configuration, secrets, database, filesystem and backups.
- The ClementineActors owner and maintainer, the Bridge contract's owner and `operator` role, their proxy admins, and the security council.

Not trusted:

- Every other Citrea RPC.
- Provers: the Citrea light client prover and Succinct's SP1 prover network, if used.
- Fee and broadcast services, such as the mempool API.
- Messages from other actors, non-owner RPC request contents, and Bitcoin transactions and witnesses created by others.

Assumptions:

- Each node sets its own finality depth (`FINALITY_DEPTH`), below the paramset's `max_confirmation_delay`. Once a block has that many confirmations, it is not reorged out; equivalently, every reorg replaces fewer than `FINALITY_DEPTH` blocks. Deposit safety relies on the depth of the honest watchtower, not on the depth of any other actor.
- A transaction that pays the market feerate and reaches miners confirms within the paramset's `max_confirmation_delay`, minus the finality depth of the node that sends it, after it becomes valid. So a node's reaction to a transaction confirms within `max_confirmation_delay` of that transaction (`docs/timelocks.md`).
- On mainnet, Citrea's Bitcoin light client admits a Bitcoin block to Bridge inclusion proofs only after six confirmations. Clementine may sign a `MoveToVault` earlier, but Citrea cannot mint from its inclusion until that depth is reached.
- The first v2 deployment upgrades from Clementine v0.7.0 (migrations `0001`–`0002`). No intermediate v2 revision has been deployed: no live database has applied an earlier revision of v2 migrations `0003`–`0005` or stored an earlier v2 Argo evaluator artifact.
- The v0.7.0-to-v2 upgrade is performed with no active kickoff or challenge, no pending deposit or withdrawal, and no old-version tx-sender queue entry or duty still needed to protect funds or reimburse an operator. The v0.7 schema is dropped only after these obligations are settled.
- Honest watchtowers and operators stay online and hold enough funds for expected fees and collateral.
- Actors protect their gRPC endpoints with IP firewalls in addition to Clementine's mutual TLS authentication, allowing connections only from expected peers and owner callers.
- Setup database state is part of cryptographic safety. If it is lost, the operator or watchtower is replaced.
- The ClementineActors owner and maintainer keep the number of watchtowers an operator runs garbled setups with at about 50 or fewer, even if the contract allows more.
- Each operator's remaining kickoff rounds are monitored, and the operator is replaced or new operators are added before they run out.
- After a bridge version or security council change, every deposit is replaced and each old `CircuitGenerated` output is spent by its security council, only after its operator and watchtower have a setup for the new version or council.
- During a bridge version upgrade, either honest watchtowers keep the old version running until new-version setups exist for every operator, or the security council protects the deposits until then. The same protection applies before retiring an active setup when its garbling format, secret derivation or Groth16 verification key changes.
- A bridge version upgrade changes only `bridge_version` on `ProtocolParamset` (not timelocks, counts, amounts, or other protocol parameters). Changing other `ProtocolParamset` fields requires a new deployment with new operator collaterals.
- During a bridge version change, the security council spends the `Freeze` output of a malicious `FreezeRound` from an older-version setup before it can lead to a `Slash`.
- After a security council change on ClementineActors, same council won't be set again.

A finding that needs a trusted party to act maliciously or an assumption to break is out of scope.

## Attack paths

These are starting points, not a complete list. Look for other paths too and report what you find.

Theft that completes before anyone can react:

- Optimistic payout: signers sign a payout that a matching burned withdrawal of that deposit does not back.
- Early reimbursement: an operator sends `Reimburse` before an honest watchtower can confirm `Slash`. For example, a deposit gets signed while the operator's round chain already lets a kickoff for it reach `Reimburse` soon.
- Signer signatures: a signature on `MoveToVault`, `EmergencyStop`, `Reimburse` or `OptimisticPayout` is reused or combined into another spend, or signers sign a vault that an attacker can spend.
- Citrea Bridge: cBTC is minted without a matching vault, or a withdrawal is paid from a vault other than its deposit's.

Theft through a dispute the operator should lose:

- Blind watchtower: the honest watchtower has no working challenge path with an active operator, misses a kickoff, or uses its one challenge for that operator on a kickoff the operator can answer.
- False win: the operator wins a challenge without a valid payout, because a proof, circuit, garbled circuit, adaptor signature or Winternitz commitment accepts what it should reject, or because the circuit rejects an honest watchtower's claim.
- Missed deadline: an honest response confirms too late, because of timelock ordering, finality or light-client lag, pinning, replacement cycling, attacker-induced fees or tx-sender faults.
- Lost watch: an upgrade, a disabled actor or crash recovery leaves a signed `Reimburse` that no honest watchtower still guards.

Other losses:

- Honest operator: it pays a withdrawal it cannot claim, cannot answer a false challenge in time, or malicious watchtowers keep it from reaching its next round.
- One-time secrets: nonces, adaptor secrets or Winternitz keys are reused after a retry, crash or concurrent session, or the garbled setup, logs or RPC responses leak secrets.
- Reveal of an important ZK proof private input secret, when SP1_PROVER=network is used.
- Authorization: an RPC caller reaches owner-only operations, or a peer passes as another actor.
- Relay: the aggregator changes, replays or reorders a message between actors, or gives actors different views of a deposit or setup, so that an honest actor signs or accepts something that causes a loss, or a denial of service that needs manual database changes to fix.
- Unconfirmable graph: a presigned transaction is invalid or nonstandard, so the funds or responses that depend on it are stuck. `ExtendedRound`, extended-slot kickoffs and `BurnConnectors` are nonstandard by design.

## Intended/known behavior

These are not bugs by themselves:

- The standalone tx-sender JSON-RPC server has no authentication and relies on network isolation; only trusted internal callers can reach it.
- The owner of a registered withdrawal UTXO can spend it instead of letting the operator's payout confirm. An operator does not request a kickoff for a spend whose OP_RETURN marker names another operator. The withdrawal UTXO owner's `SIGHASH_SINGLE | ANYONECANPAY` payout signature commits to the user output; a conflicting spend without that output requires a different signature from the UTXO owner. Such a self-spend alone does not demonstrate a loss to an honest party.
- Signers use `SIGHASH_NONE` for the vault input of `Reimburse`, so an operator can choose its reimbursement output after the payout. The operator must still sign its own reimbursement inputs, and the honest watchtower guards the payout condition.
- A malicious operator may choose commitments or seeds that expose secrets of its own garbled setup before Assert. That alone is not a finding unless it exposes an honest party's secret or causes an honest party's loss.
- Off-mainnet relaxations: SP1 mock proving and the development Groth16 key, mock Citrea light-client receipts, example keys, development certificates and small regtest parameters.
- Denial of service by a service that an honest actor depends on, such as a stopped Citrea light client prover, if it shows clearly in the actor's task errors or RPC error responses. Such an issue is fixed within days, and the protocol's timelocks leave enough time for that.
- The aggregator and the holder of the emergency-stop decryption key can use a deposit's signed EmergencyStop transaction to move the deposit to the security council at any time. The security council then settles users and operators, or creates replacement deposits. Theft that an emergency stop could prevent is still a vulnerability.
- Burning late challenges (`BurnConnectors` and `BurnChallenge`) is a manual path, with nonstandard transactions.
- After the owner disables an operator, only the watchtowers that were active at that time defend its rounds. A watchtower added later does not run a garbled setup with a disabled operator. For the deposits that the disabled operator can still send kickoffs for, the honest watchtower of the trust model must be one of those watchtowers.
- When an operator's payout is finalized while the vault output is spent in the mempool, the operator does not request a kickoff, because a kickoff is then dangerous or wastes fees. It does not request one later if that spend is replaced and the vault is unspent again, for example after the aggregator replaces an EmergencyStop it broadcast. The operator's automatic reimbursement then needs a replacement deposit.
- Signers' checks of an operator's history before signing its reimbursements are defense in depth. Safety relies on the honest watchtower: it refuses a garbled setup with an operator that has an invalid kickoff final under its finality depth, or a round its collateral moved past with a kickoff or reimbursement connector that has no spend final under its finality depth, and it challenges every later kickoff. Signers sign without waiting for the Citrea light client to judge a kickoff.
- ClementineActors records a garbled setup without checking that its `CircuitGenerated` is on Bitcoin. This is one more transaction to mine: the honest watchtower queues it before it releases its last setup signature, and anyone can send it from the setup proven on the contract. A setup whose `CircuitGenerated` is not mined yet is not a finding by itself.
- Operators and watchtowers check a setup counterparty's eligibility with a plain call to their own Citrea RPC, so a malicious RPC can make them run a garbled setup with an ineligible actor.
- Memory use that peers can cause in an honest actor, up to 4 GiB per actor process with at most 100 peers.
- Fees returned from mempool.space can be maliciously low to prevent tx inclusion.
- The tx-sender outbids a conflict that pays below its target fee rate, whatever the conflict's absolute fee, unless the tx-sender's own transaction spends the shared input with a key-path `SIGHASH_SINGLE | ANYONECANPAY` signature. The target fee rate and Bitcoin Core's cluster size limit bound the extra fee. This is not a finding by itself.

## Severity

Rate a finding by its demonstrated mainnet impact: funds lost or frozen, keys exposed, or an honest party slashed or not reimbursed. Denial of service and fee waste matter only when they cause such a loss or are unbounded. A non-mainnet finding is at most medium; rate it by the same impacts on that network. A tx sender failure that needs several independent unlikely events to coincide is informational, unless an attacker can cause it.
