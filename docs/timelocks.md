# Timelocks

This document fixes Clementine's relative timelocks from a few assumptions, proves the safety
properties under them, and derives the values. Times are in mainnet days unless they are in blocks.
1 day is 144 blocks, and the timelock unit `D` is half a day (72 blocks).

## Summary

**Assumptions.**

1. **Confirmation.** Each node picks its own finality depth `F` (`FINALITY_DEPTH`), with
   `1 ≤ F < D`. It acts on a transaction once that transaction is final under `F`, and its
   answer confirms within `D − F` of being valid and queued. So an honest reaction to a
   confirmed transaction takes less than `D`, and a transaction queued before it becomes valid
   confirms within `D` of being valid. Honest transactions follow TRUC 1p1c. A malicious
   transaction confirms at once.
2. **Proving.** The honest operator has its Assert ready within `X` = 1 day of seeing
   PostChallenge. Real proving takes much less. The rest covers a malicious watchtower that commits
   the work of a secretly mined fork ahead of Bitcoin: Assert must beat that work, so the operator
   first waits for Bitcoin to catch up.
3. **Decryption.** The honest watchtower evaluates the garbled circuit (decrypts the disprove
   data) within `Y` = `D` = 0.5 days of seeing a bad Assert.
4. **Hash power.** The attacker has at most `α` = 45% of the hash rate, sustained.
5. **Reorgs.** A node is safe while no reorg is deeper than its own `F`. Bridge safety needs one
   honest watchtower with a setup for the operator, and that watchtower's `F`.

**One race rule.** An honest party wins a race when its steps fit in the time the attacker must
wait. Each honest transaction costs `D`, including the finality wait when it reacts to a confirmed
transaction, and each off-chain task costs its own bound (`X` for the Assert proof, `Y` for
Disprove decryption). The confirmation of Assert and Disprove are transactions like any other, so
their `D` comes from assumption 1 and is not part of `X` or `Y`.

**Recipe.** Every timelock follows from `D`, `X`, `Y` and `α`. No timelock depends on a node's `F`:
a deeper `F` leaves a node less of `D` to confirm in, not a later deadline.

| Parameter | Formula | Mainnet blocks | Days |
|---|---|---|---|
| `timelock_to_round` | `D` | 72 | 0.5 |
| `timelock_to_ready_to_reimburse` | `6D` | 432 | 3 |
| No-challenge wait `K` | `7D` | 504 | 3.5 |
| `ready_to_reimburse_slash_timelock` | `3D` | 216 | 1.5 |
| `assert_timeout_timelock` | `X + D` | 216 | 1.5 |
| `disprove_timeout_timelock` | `Y + D` (`2D`) | 144 | 1 |
| PostChallenge delay `P` (off-chain) | smallest block count above `α / (1 − 2α) · (X + 3D)` | 1621 | 11.26 |
| `challenge_timeout_timelock` | `P + D` | 1693 | 11.76 |
| `round_slash_timelock` | `P + X + Y + 5D` (`P + X + 6D`) | 2197 | 15.26 |
| `burn_connectors_timelock` | `P + X + Y + 10D` (`P + X + 11D`) | 2557 | 17.76 |
| Worst case: a malicious freeze is cleared | `P + X + Y + 5D` (`P + X + 6D`) | 2197 | 15.26 |
| Worst case: an honest operator reaches the next round | `P + X + Y + 8D` (`P + X + 9D`) | 2413 | 16.76 |

`α / (1 − 2α)` is 4.5 at 45%. Each extra day of `X` adds 5.5 days to the challenge path and
nothing to `K`.

The races behind the recipe follow. The rest of this document proves each one.

| # | Race | Honest steps | Attacker's wait | Inequality |
|---|---|---|---|---|
| C1 | PostChallenge before ChallengeTimeout | The deadline `P` becomes final and PostChallenge confirms (`D`) | `T_CT` | `P + D ≤ T_CT` |
| C2 | Disprove before DisproveTimeout | Decryption (`Y`) and Disprove (`D`) | `T_DT` | `Y + D ≤ T_DT` |
| C3 | Work race | The operator mines until ChallengeTimeout opens (`T_CT`), then through `T_AT` and AssertTimeout (`D`) | `P` of honest work | `0.45 · (T_CT + T_AT + D) < 0.55 · P` |
| C4 | Slash after a delayed ReadyToReimburse | Slash (`D`) | `T_R` | `D ≤ T_R` |
| C5 | Slash after a late kickoff | UnspentKickoff, a late ExtendedRound's UnspentKickoff and the freeze (`3D`), slash (`D`) and `T_SRR` | `K` | `T_SRR + 4D ≤ K` |
| C6 | Slash before BurnChallenge | Late kickoff and freeze (`3D`), `T_SR`, front-run slash and its retry (`2D`) | `T_BC`, and `T_SR` for the ReadyToReimburse slash | `T_SR + 5D ≤ T_BC`, `T_SRR ≤ T_SR` |
| C7 | Assert before AssertTimeout | Proof (`X`) and Assert (`D`) | `T_AT` | `X + D ≤ T_AT` |
| C8 | Clearing a malicious freeze before the round slash | Front-run ChallengeTimeout (`D`), proof (`X`), Assert (`D`), `T_DT`, DisproveTimeout (`D`) after `T_CT` | `T_SR` | `T_CT + X + T_DT + 3D ≤ T_SR` |
| C9 | Next Round after a freeze during ReadyToReimburse | ReadyToReimburse (`D`), `T_R`, Round (`D`) | `T_SRR` | `T_R + 2D ≤ T_SRR` |

C1 to C6 keep a malicious operator from the next round. C7 to C9 keep a malicious watchtower from
slashing an honest operator. C4, C9 and C5 chain into `K ≥ T_SRR + 4D ≥ T_R + 6D ≥ 7D`.

## Notation

| Symbol | Parameter |
|---|---|
| `D` | Honest confirmation bound (`max_confirmation_delay`), including the finality wait of a reaction |
| `F` | A node's finality depth (`FINALITY_DEPTH`, node config, not in the paramset): `1 ≤ F < D` |
| `X` | Honest operator's bound for having Assert ready, including the wait for Bitcoin to catch up with a claimed secret fork |
| `Y` | Honest watchtower's bound for garbled-circuit evaluation (decryption) before Disprove (`D`) |
| `T_R` | `timelock_to_round`: ReadyToReimburse(r) to Round(r+1) |
| `T_RR` | `timelock_to_ready_to_reimburse`: EndRound(r) to ReadyToReimburse(r) |
| `K` | `T_RR + T_R`, the no-challenge wait from EndRound(r) to Round(r+1) |
| `T_SRR` | `ready_to_reimburse_slash_timelock`: FreezeRound(r) to Slash(r, ReadyToReimburse) |
| `T_SR` | `round_slash_timelock`: FreezeRound(r) to Slash(r, Round) and Slash(r, EndRound) |
| `T_CT` | `challenge_timeout_timelock`: FreezeRound(r) to ChallengeTimeout |
| `P` | The watchtower's `POST_CHALLENGE_DELAY`: FreezeRound(r) to its PostChallenge deadline (off-chain, not in the paramset) |
| `T_AT` | `assert_timeout_timelock`: PostChallenge to AssertTimeout |
| `T_DT` | `disprove_timeout_timelock`: Assert to DisproveTimeout |
| `T_BC` | `burn_connectors_timelock`: EndRound(r) to BurnConnectors(r) |

A relative timelock `T` on an output that confirms at `t` lets the spend confirm at `t + T`.

## Model

- **Rule R (honest confirmation).** The state machines follow blocks that are final under the
  node's `F`, so a node queues its reaction to a transaction `F − 1` blocks after that
  transaction confirms, and acts on a block-height deadline `F − 1` blocks after that height. The
  reaction then confirms within `D − F`, so less than `D` after the transaction or the deadline.
  The tx sender checks timelocks against the chain tip, so a transaction queued before it
  becomes valid confirms less than `D` after it is valid. The watchtower queues every Slash when
  it sees the freeze, and AssertTimeout at CircuitGenerated. The operator queues
  ChallengeTimeout and DisproveTimeout when it sees the freeze, and Round(r+1) at EndRound(r).
  `F < D ≤ T_SRR ≤ T_SR` and `F < D ≤ T_CT`, so each of these is queued before it is valid.
- **Finality depth changes.** A node may restart with another `F`. Its state machines resolve
  every event against the finalized height of the current `F`, so a deeper `F` delays reactions
  it has not taken yet and a shallower one takes them sooner. A reaction already taken is not
  undone. Rule R holds for each event under the `F` the node runs with when the event becomes
  final, as long as `F < D`.
- **TRUC.** Honest transactions follow the 1p1c rule: a package is one transaction plus its anchor
  child. A transaction is broadcast only after its parent confirms, so `n` dependent honest
  transactions take up to `n · D`.
- **Rule U (unspent connectors).** The watchtower's UnspentKickoffs for round r, including one
  that burns the ExtendedRound generator, are a reaction to EndRound(r). EndRound does not spend
  the generator, so the operator can front-run that UnspentKickoff with ExtendedRound(r) within
  `D` of EndRound(r). The UnspentKickoffs for the ExtendedRound's connectors are a reaction to the
  ExtendedRound (`states/kickoff_watcher.rs`). So within `2D` of EndRound(r), either an
  UnspentKickoff confirms or the operator has spent every connector of round r.
- **Rule X (proving).** The honest operator broadcasts Assert less than `X` after it sees
  PostChallenge. This includes any wait for Bitcoin to catch up with a claimed secret fork
  (assumption 2). Rule R then confirms it within `D` of PostChallenge confirming, plus `X`.
- **Rule M (attacker).** A malicious actor's transaction confirms at the moment it becomes valid,
  or at any later time the attacker chooses.
- **Rule H (hash power).** The attacker has at most 45% of the hash rate, sustained: over any
  interval it mines at most 0.45/0.55 blocks per honest block. The operator's fork for a false proof
  starts at or before its kickoff, because each proof against a valid claim needs a chain that
  differs from Bitcoin at or below the kickoff's height.
- **Rule S (setup history).** A watchtower runs a setup with an operator only if every kickoff of
  that operator that is final under the watchtower's `F` is valid, and every round the collateral
  moved past has spent all of its kickoff and reimbursement connectors at heights that are final
  under `F` (`chain/collateral.rs`, `chain/operator_history.rs`). An ended round with a connector
  spend that is not final yet rejects the setup, as it does for signers. An unfinalized confirmed
  kickoff in the current open round is allowed — its `EndRound` is not confirmed yet, so the
  kickoff watcher sees it once it is final. The watchtower checks again right before it queues
  CircuitGenerated, because the operator decides how long the setup takes. Any kickoff that is not
  final at the second check sits in a round whose `EndRound` was not confirmed at the second check,
  and is caught by the kickoff watcher, which replays the operator's round chain from round 0 once
  the setup is complete.
- An honest party wins a race if its deadline is not later than the attacker's earliest
  confirmation.

## Facts from the transaction graph

1. Reimburse(r, i) spends `Round(r+1).Reimburse(i)`, or `ExtendedRound(r+1).Reimburse(i)` for an
   extended kickoff (`core/src/protocol/tx/reimburse.rs`). So **Round(r+1) is the gate to theft**.
   Round(r+1) spends `ReadyToReimburse(r).Collateral` after `T_R`. ReadyToReimburse(r) spends
   `EndRound(r).Collateral` after `T_RR`.
2. `EndRound(r).Collateral` has three spenders: ReadyToReimburse(r), UnspentKickoff (no timelock)
   and Slash(r, EndRound) (`unspent_kickoff.rs`, `slash.rs`).
3. Slash(r, ReadyToReimburse) spends `ReadyToReimburse(r).Collateral` and the freeze after
   `T_SRR`. Slash(r, Round) and Slash(r, EndRound) spend the freeze after `T_SR` (`slash.rs`).
   No slash of round r is possible once Round(r+1) has spent the collateral.
4. Only these transactions spend the freeze: the slashes; ChallengeTimeout, after `T_CT` and with
   `CircuitGenerated.OperatorConnector`; DisproveTimeout, after `T_DT` from Assert; and
   BurnChallenge, with a BurnConnectors(r) connector (or a Security Council spend on its council
   leaf). Because the freeze's protocol leaf is a 2-of-2 operator+watchtower multisig, neither
   the operator nor the watchtower can spend or pin the freeze any other way.
5. `CircuitGenerated.OperatorConnector` is a 2-of-2 operator+watchtower multisig presigned only in
   PostChallenge and ChallengeTimeout, so PostChallenge removes ChallengeTimeout and neither party
   can spend or pin `OperatorConnector` with any other transaction. Likewise, `PostChallenge`'s
   `AssertTimeout` leaf requires the watchtower's signature (`<T_AT> OP_CSV OP_DROP <wt_pk> OP_CHECKSIG`).
6. FreezeRound spends `CircuitGenerated.FreezeSource`. The watchtower queues CircuitGenerated
   before it releases its last setup signature, and anyone can send it from the setup proven on
   Citrea, so it confirms during the setup and a freeze is a single transaction.
7. The honest operator sends EndRound only after every kickoff connector and the generator are
   spent on chain (`states/round/mod.rs`). It sends ReadyToReimburse(r) only when no confirmed
   freeze of round r is live (`operator/duties.rs`, `garbled_setup/live_challenge.rs`).

## Malicious operator, honest watchtowers

Let `e` be the time EndRound(r) confirms. By Fact 1, theft needs Round(r+1), so the operator
must send EndRound(r).

**Lemma 1 (the freeze comes early).** For any kickoff of round r that the operator can still get
reimbursed, FreezeRound(r) confirms at `F_r < e + 3D`.

*Proof.* By Rule S, the kickoff is not final under the watchtower's `F` at its setup's second
check, or the watchtower would have refused the setup. So the watchtower sees it through its
kickoff watcher, and `EndRound(r)` was not confirmed at the second check. Let `k` be the time the
kickoff confirms. If `k ≤ e`, `CircuitGenerated` (queued at the second check, before `e`) confirms
before `e + D`, so `FreezeRound(r)` confirms before `e + 2D` (and `< k + D ≤ e + D` once
`CircuitGenerated` is already confirmed). If `k > e`, the connector was unspent at `e`. By Rule U,
within `2D` of `e` either an UnspentKickoff confirms or the operator has spent every connector. An
UnspentKickoff spends `EndRound(r).Collateral`, which rules out ReadyToReimburse(r) and Round(r+1).
So `k < e + 2D`, and `F_r < k + D < e + 3D`. ∎

The watchtower freezes the kickoff's own round (`watchtower/duties.rs`), and Lemma 1 is why that
is always in time.

**C1. `T_CT ≥ P + D`.** The watchtower's deadline at `F_r + P` fires when that height is final,
and PostChallenge confirms before `F_r + P + D ≤ F_r + T_CT`, the earliest ChallengeTimeout.
After that, ChallengeTimeout is impossible (Fact 5). Watchtower startup rejects a
`POST_CHALLENGE_DELAY` that breaks C1 (`config/actor.rs`).

**C2. `T_DT ≥ Y + D`.** An Assert with a proof the circuit rejects confirms at `a`. The watchtower
evaluates the garbled circuit within `Y` and its Disprove confirms before `a + Y + D ≤ a + T_DT`,
the earliest DisproveTimeout.

**C3. `0.45 · (T_CT + T_AT + D) < 0.55 · P`.** This is the work race. The watchtower proves its
claim to its finalized tip when the deadline fires, so the claim covers at least `P` of honest
blocks after the fork point. Whenever the watchtower sends PostChallenge, it confirms before
ChallengeTimeout opens at `F_r + T_CT` (C1), so the watchtower's AssertTimeout confirms before
`F_r + T_CT + T_AT + D`. The operator mines for less than `T_CT + T_AT + D`, and under Rule H its
private chain has less work than the claim when the inequality holds. Starting the fork earlier
adds work to both chains at the same ratio, so it only helps the claim. With C1 at equality, the
operator mines `y = T_AT + 2D` after the claim, and the condition is `P > 4.5 · y`, or
`P > α / (1 − 2α) · y` in general. With `T_AT = X + D` this is `P > 4.5 · (X + 3D)`.

**C4. `T_R ≥ D`** and **C5. `K ≥ T_SRR + 4D`.** Together they make the slash beat Round(r+1).
Let `x ≥ e + T_RR` be the time ReadyToReimburse(r) confirms. The watchtower queued
Slash(r, ReadyToReimburse) when it saw the freeze (Rule R). The slash is valid at
`v = max(F_r + T_SRR, x)` and confirms before `v + D`. Round(r+1) confirms no earlier than
`x + T_R`.

- If `v = x`, C4 gives `x + D ≤ x + T_R`.
- Otherwise `F_r + T_SRR + D < e + T_SRR + 4D ≤ e + K ≤ x + T_R`, by Lemma 1 and C5.

**C6. `T_SRR ≤ T_SR` and `T_BC ≥ T_SR + 5D`.** The freeze is not burned before a slash.
BurnChallenge needs BurnConnectors(r), which confirms no earlier than `e + T_BC`.

- If the collateral is still in EndRound(r) at `F_r + T_SR`, the queued Slash(r, EndRound)
  starts then. Either that slash confirms before `F_r + T_SR + D`, or the operator spends the
  collateral first with ReadyToReimburse at `x < F_r + T_SR + D`.
- Once the collateral is in ReadyToReimburse, its slash is valid at `max(x, F_r + T_SRR)`.
  Because `T_SRR ≤ T_SR`, that is before `F_r + T_SR + D`, and the slash confirms within
  another `D`.

In every case a slash confirms before `F_r + T_SR + 2D < e + T_SR + 5D ≤ e + T_BC`. Without
`T_SRR ≤ T_SR`, the ReadyToReimburse slash could open after BurnChallenge.

**Theorem 1.** Under C1 to C6, Round(r+1) never confirms after a malicious kickoff in round r
while one honest watchtower has a setup with the operator.

*Proof.* By Lemma 1 the freeze confirms before `e + 3D`. Fact 4 lists every way to spend it.
ChallengeTimeout is closed by C1, DisproveTimeout by C2 and C3, and BurnChallenge by C6. So the
freeze is live until a slash spends it, and by C4 and C5 a slash confirms before Round(r+1) can. ∎

Theorem 1 does not rely on signers. Signers run the same history check before they sign an
operator's reimbursements (`signer/mod.rs`), and refuse a deposit whose own kickoff is already on
chain or in the mempool, but both are defense in depth.

## Malicious watchtower, honest operator

The watchtower can freeze any round once, at any time `f`, and its transactions confirm at once.

**C7. `T_AT ≥ X + D`.** PostChallenge confirms at `p`. By Rule X the operator broadcasts Assert
before it has seen PostChallenge for `X`, and by Rule R it confirms before
`p + X + D ≤ p + T_AT`. So AssertTimeout never confirms first. The operator answers every
PostChallenge, with or without a freeze (`states/garbled_challenge.rs`), so this also holds when
PostChallenge comes before the freeze.

**C8. `T_SR ≥ T_CT + X + T_DT + 3D`.** The freeze is cleared before the Round and EndRound
slashes open.

- The operator queued ChallengeTimeout when it saw the freeze (Rule R). It is valid at
  `f + T_CT` and confirms before `f + T_CT + D`, unless the watchtower front-runs it with
  PostChallenge at `p < f + T_CT + D`. PostChallenge spends a CircuitGenerated output, not the
  freeze, so `p` can also be before `f`.
- Then Assert confirms at `a < p + X + D` (C7). The operator queues DisproveTimeout when it sees
  the freeze, before `f + D`, and it is valid `T_DT` after Assert, so it confirms before
  `max(a + T_DT, f + D) + D`. Here `a + T_DT + D < f + T_CT + X + T_DT + 3D ≤ f + T_SR`, and
  `f + 2D < f + T_SR`.
- Disprove is impossible against a valid proof, and AssertTimeout is impossible by C7.
- The challenge spends no round output, so this holds for a freeze of any round, including a future
  one. The honest operator keeps its collateral out of ReadyToReimburse while the freeze is live
  (Fact 7).

**C9. `T_SRR ≥ T_R + 2D`.** A freeze can land while ReadyToReimburse(r) is waiting to confirm. The
operator checked for live freezes when it broadcast ReadyToReimburse at `t_b`, so `f ≥ t_b` and
ReadyToReimburse confirms at `x < t_b + D ≤ f + D`. Round(r+1) was queued at EndRound(r), so it
confirms before `x + T_R + D < f + T_R + 2D ≤ f + T_SRR`, and after that no slash of round r is
possible (Fact 3).

UnspentKickoff cannot hit the honest operator, because it sends EndRound only after every connector
is spent (Fact 7).

**Theorem 2.** Under C7 to C9, an honest operator is never slashed. A malicious freeze is cleared
less than `T_CT + X + T_DT + 3D` after it confirms. ReadyToReimburse, `T_R` and Round(r+1) then
take less than another `3D`, including the operator's finality wait.

## Values

The recipe in the summary takes each inequality at equality, except C3, which is strict:

- C4, C9 and C5 give `T_R = D`, `T_SRR = 3D` and `K = 7D`, so `T_RR = 6D`.
- C7 gives `T_AT = X + D`, and C2 gives `T_DT = Y + D = 2D`.
- With C1 at equality, C3 gives the smallest block count `P` above `4.5 · (X + 3D)`. At equality
  the two chains tie.
- C1 gives `T_CT = P + D`, C8 gives `T_SR = T_CT + X + T_DT + 3D = P + X + Y + 5D`, and C6 gives
  `T_BC = T_SR + 5D`.

The paramset stores `T_CT`, not `P`. The latest delay C1 allows, `T_CT − D`, is exactly `P`. A
watchtower that sets an earlier `POST_CHALLENGE_DELAY` gets more time for its claim proof but
lowers the hash rate C3 holds against. The default is `T_CT − D − X` (`config/actor.rs`,
`ProtocolParamset::default_post_challenge_delay`), which leaves `X` for proving the claim and `D`
for finality and confirmation before `T_CT`. With fast proving, PostChallenge confirms well before
ChallengeTimeout, so AssertTimeout comes earlier and C3 holds against over 44% of the hash rate on
every network (and over 42% on mainnet/testnet4, or over 40% on devnet, even if claim proving takes
the full `X`).

`timelocked_paramset` (`crates/clementine-config/src/protocol.rs`) computes these in blocks from
the network's `D`, `X`, and `Y = D`:

- Mainnet and testnet4: `D = 72` (half a day), `X = 144` (1 day).
- Devnet (10-second signet blocks): `D = 16` (2m 40s), `X = 180` (30 minutes).
- Regtest: `D = 12` (leaving room above the 5-block test finality depth for two-step CPFP fee-payer
  confirmation and reorgs), `X = 3`.

Values in blocks, with the previous values in days:

| Parameter | Formula | Previous (days) | Mainnet, testnet4 | Devnet | Regtest |
|---|---|---|---|---|---|
| `max_confirmation_delay` (`D`) | `D` | 1 | 72 | 16 | 12 |
| `proving_time` (`X`) | `X` | — | 144 | 180 | 3 |
| `timelock_to_round` | `D` | 1 | 72 | 16 | 12 |
| `timelock_to_ready_to_reimburse` | `6D` | 4 | 432 | 96 | 72 |
| No-challenge wait `K` | `7D` | 5 | 504 | 112 | 84 |
| `ready_to_reimburse_slash_timelock` | `3D` | 3 | 216 | 48 | 36 |
| `assert_timeout_timelock` | `X + D` | 3 | 216 | 196 | 15 |
| `disprove_timeout_timelock` | `Y + D` (`2D`) | 2 | 144 | 32 | 24 |
| PostChallenge delay `P` | `⌊4.5 · (X + 3D)⌋ + 1` | 3 | 1621 | 1027 | 176 |
| Default `POST_CHALLENGE_DELAY` | `T_CT − D − X` | — | 1477 | 847 | 173 |
| `challenge_timeout_timelock` | `P + D` | 7 | 1693 | 1043 | 188 |
| `round_slash_timelock` | `P + X + Y + 5D` | 15 | 2197 | 1303 | 251 |
| `burn_connectors_timelock` | `P + X + Y + 10D` | 21 | 2557 | 1383 | 311 |

The previous values failed C3: with `T_AT = 3` and `D = 1`, `P = 3` needs more than
`4.5 · (3 + 2) = 22.5` days. The test `timelocks_satisfy_the_race_inequalities` checks C1 to C9
for every network, and `FinalityDepth::validate_for` rejects a node whose `F` is not below `D`.

**Choosing `F`.** `F` buys reorg safety with the node's confirmation time: with `F = 36` on
mainnet, a node has 36 blocks to confirm each answer. Citrea finalizes at 6 blocks on mainnet, so
a watchtower that judges kickoffs at a shallower depth than the light client waits for the light
client anyway.

**Other proving bounds.** Mainnet values in days (with `Y = D = 0.5`). `K` stays at 3.5 days for any `X`:

| `X` | `T_AT` | `P` | `T_CT` | `T_SR` | `T_BC` | Freeze cleared | Next round |
|---|---|---|---|---|---|---|---|
| 0 | 0.5 | 6.76 | 7.26 | 9.76 | 12.26 | 9.76 | 11.26 |
| 0.5 | 1 | 9.01 | 9.51 | 12.51 | 15.01 | 12.51 | 14.01 |
| **1** | **1.5** | **11.26** | **11.76** | **15.26** | **17.76** | **15.26** | **16.76** |
| 1.5 | 2 | 13.51 | 14.01 | 18.01 | 20.51 | 18.01 | 19.51 |
| 2 | 2.5 | 15.76 | 16.26 | 20.76 | 23.26 | 20.76 | 22.26 |
| 2.5 | 3 | 18.01 | 18.51 | 23.51 | 26.01 | 23.51 | 25.01 |

## Slack in the normal case

The proofs use the worst case `D` for every honest transaction. When transactions confirm in about
`c` (an hour or less), an honest actor that is down or fixing a bug has this much time per race,
less its finality wait:

| Race | Actor | Slack | Tight constraint |
|---|---|---|---|
| Freeze and then slash after a kickoff just before EndRound | Watchtower | `K − T_SRR − 2c` ≈ 2 days | C5, inside `K` |
| Same, after a late ExtendedRound (UnspentKickoff, its UnspentKickoff, freeze, slash) | Watchtower | `K − T_SRR − 4c` ≈ 2 days in total | C5, inside `K` |
| Slash when the operator delays ReadyToReimburse | Watchtower | `T_R − c` ≈ 12 hours | C4, inside `K` |
| UnspentKickoff before ReadyToReimburse | Watchtower | `T_RR − c` ≈ 3 days | none |
| PostChallenge before ChallengeTimeout | Watchtower | `T_CT − P − c` ≈ 12 hours (same at default `POST_CHALLENGE_DELAY` after subtracting `X`, or up to `D + X − c` ≈ 1.5 days with fast proving) | C1 |
| Disprove before DisproveTimeout | Watchtower | `T_DT − Y − c` ≈ 12 hours (up to `T_DT − c` ≈ 1 day with fast decryption) | C2 |
| AssertTimeout (adds to the operator's mining time) | Watchtower | ≈ 12 hours at 45% | C3 |
| Wait out a claimed secret fork, prove and send Assert | Operator | `T_AT − c` ≈ 1.5 days | C7 |
| ReadyToReimburse and Round(r+1) after a freeze | Operator | `T_SRR − T_R − 2c` ≈ 1 day | C9, inside `K` |

The slack inside `K` cannot grow without growing `K`: C4, C9 and C5 fix every term. The races
outside `K` cost only challenge time. Each extra day of slack on `T_DT` or `T_CT − P` adds a day to
`T_SR` and `T_BC`. Each extra day of AssertTimeout or PostChallenge delay costs 4.5 days of `P`.
Without that, a slower watchtower lowers the hash-rate bound rather than breaking safety outright.

## Caveats

- **Rule H is an expected-rate bound.** Block discovery is random. At `P` ≈ 11.3 and `y` ≈ 2.5
  days, an operator with 45% of the hash rate still wins the work race with probability about one
  half (negative-binomial tail). The bound is safe only if 45% caps the attacker's realized work,
  not its pool share.
- **Other off-chain waits are not modeled.** Duty dispatch, the light client reaching a kickoff
  before the watchtower can judge it, the watchtower's claim proof before PostChallenge (when
  configured at the maximum delay `P`; the default delay reserves `X` for it), and the 3-block RPC
  tip lag in C9 all come on top of the finality wait and must fit in `D − F` with the confirmation.
  Each must stay well inside the slack above. One that can approach `D` needs its own term.
- **Assert waits for more work than the claim.** If the watchtower's claim proof is valid, the
  operator sends Assert only once its finalized tip has more total work than the claim
  (`operator/duties.rs`). An honest claim covers a tip below PostChallenge, so the wait is empty.
  A malicious watchtower can commit the work of a secret fork that is `k` blocks ahead of Bitcoin
  when PostChallenge confirms, and the operator then waits about `k` blocks for Bitcoin to catch
  up. `X` covers this wait only while real proving takes well under `X`: proving in `X − h` leaves
  room for a lead of about `h` blocks, plus whatever part of `D` the Assert confirmation leaves
  unused. A 45% miner gets `k` blocks ahead with probability about `0.82^k` per try, and it can
  retry privately until it does before it commits PostChallenge. With proving in half a day, a
  lead of 72 blocks fits, and a 45% miner reaches that with probability about `5 · 10⁻⁷` per try.
- **A late ExtendedRound costs one reaction (`D`)** in `K` and `T_BC`. Forcing ExtendedRound
  before EndRound in the transaction graph would remove it.
- **Reorgs.** A reorg deeper than a node's `F` can make that node act on a kickoff verdict or a
  spend that is no longer on chain. Each node is safe against reorgs up to its own `F`.
