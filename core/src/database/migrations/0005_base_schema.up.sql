CREATE TABLE IF NOT EXISTS header_chain_proofs (
    block_hash text PRIMARY KEY NOT NULL,
    block_header text,
    prev_block_hash text,
    height bigint NOT NULL,
    proof bytea
);
CREATE INDEX IF NOT EXISTS header_chain_proofs_height_idx ON header_chain_proofs(height);
CREATE INDEX IF NOT EXISTS header_chain_proofs_proven_height_idx ON header_chain_proofs(height)
WHERE proof IS NOT NULL;
-- The collateral the operator started on.
CREATE TABLE IF NOT EXISTS operator_collateral (
    operator_xonly_pk text PRIMARY KEY NOT NULL,
    collateral_funding_outpoint text NOT NULL CHECK (
        collateral_funding_outpoint ~ '^[a-fA-F0-9]{64}:(0|[1-9][0-9]{0,9})$'
    ),
    created_at timestamp NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS garbled_setup_source_bindings (
    source_outpoint bytea PRIMARY KEY NOT NULL,
    bridge_version int NOT NULL,
    operator_xonly_pk text NOT NULL,
    watchtower_xonly_pk text NOT NULL,
    -- The collateral the inscription script commits to, so a setup identifies the operator's
    -- round chain on its own.
    operator_collateral_outpoint text NOT NULL CHECK (
        operator_collateral_outpoint ~ '^[a-fA-F0-9]{64}:(0|[1-9][0-9]{0,9})$'
    ),
    security_council bytea NOT NULL,
    source_value_sat bigint NOT NULL,
    source_script_pubkey bytea NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now(),
    UNIQUE (
        operator_xonly_pk,
        watchtower_xonly_pk,
        bridge_version,
        security_council
    )
);
CREATE TABLE IF NOT EXISTS aggregator_garbled_setup_funded_sources (
    source_outpoint bytea PRIMARY KEY NOT NULL,
    bridge_version int NOT NULL,
    operator_xonly_pk text NOT NULL,
    watchtower_xonly_pk text NOT NULL,
    security_council bytea NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now(),
    UNIQUE (
        bridge_version,
        operator_xonly_pk,
        watchtower_xonly_pk,
        security_council
    )
);
CREATE TABLE IF NOT EXISTS aggregator_garbled_setup_circuit_txs (
    source_outpoint bytea PRIMARY KEY NOT NULL REFERENCES garbled_setup_source_bindings(source_outpoint),
    circuit_generated_txid text NOT NULL,
    completed_circuit_generated_tx bytea NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS garbled_setup_assert_presignatures (
    source_outpoint bytea PRIMARY KEY NOT NULL REFERENCES garbled_setup_source_bindings(source_outpoint),
    presignatures bytea NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS garbled_setup_states (
    source_outpoint bytea PRIMARY KEY NOT NULL REFERENCES garbled_setup_source_bindings(source_outpoint),
    local_role text NOT NULL CHECK (local_role IN ('operator', 'watchtower')),
    setup_entropy bytea NOT NULL CHECK (octet_length(setup_entropy) = 32),
    watchtower_winternitz_public_key bytea,
    assert_adaptor_key bytea,
    -- Hash of the operator's garbling commitment; picks the setup's BurnConnectors connectors.
    burn_seed bytea CHECK (burn_seed IS NULL OR octet_length(burn_seed) = 32),
    disprove_hashes bytea,
    evaluator_data bytea,
    challenge_path_signatures bytea,
    active boolean NOT NULL DEFAULT false,
    completed_circuit_generated_tx bytea,
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS garbled_setup_payload_metadata (
    source_outpoint bytea NOT NULL REFERENCES garbled_setup_states(source_outpoint) ON DELETE CASCADE,
    payload_variant text NOT NULL,
    payload_hash bytea NOT NULL CHECK (octet_length(payload_hash) = 32),
    message_hash bytea NOT NULL CHECK (octet_length(message_hash) = 32),
    signature bytea NOT NULL CHECK (octet_length(signature) = 64),
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now(),
    PRIMARY KEY (source_outpoint, payload_variant)
);
CREATE TABLE IF NOT EXISTS garbled_setup_message_failures (
    source_outpoint bytea NOT NULL,
    payload_variant text NOT NULL,
    accepted_payload_hash bytea CHECK (
        accepted_payload_hash IS NULL
        OR octet_length(accepted_payload_hash) = 32
    ),
    received_payload_hash bytea NOT NULL CHECK (octet_length(received_payload_hash) = 32),
    message_hash bytea NOT NULL CHECK (octet_length(message_hash) = 32),
    signature bytea CHECK (
        signature IS NULL
        OR octet_length(signature) = 64
    ),
    reason text NOT NULL CHECK (
        reason IN (
            'payload_conflict',
            'validation_error'
        )
    ),
    detail text,
    created_at timestamp NOT NULL DEFAULT now(),
    PRIMARY KEY (source_outpoint, payload_variant)
);
CREATE TABLE IF NOT EXISTS garbled_challenge_targets (
    source_outpoint bytea PRIMARY KEY NOT NULL REFERENCES garbled_setup_source_bindings(source_outpoint),
    kickoff_tx bytea NOT NULL,
    kickoff_block_height int NOT NULL,
    -- The Winternitz-committed PostChallenge payload, kept so a retry signs the same message
    -- with this challenge's one-time key.
    post_challenge_payload bytea,
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS garbled_challenge_operator_proofs (
    source_outpoint bytea PRIMARY KEY NOT NULL REFERENCES garbled_setup_source_bindings(source_outpoint),
    compressed_g16_proof bytea NOT NULL,
    circuit_output bytea NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS deposits (
    deposit_id serial PRIMARY KEY,
    deposit_outpoint text UNIQUE NOT NULL CHECK (
        deposit_outpoint ~ '^[a-fA-F0-9]{64}:(0|[1-9][0-9]{0,9})$'
    ),
    deposit_params bytea,
    move_to_vault_txid bytea
);
CREATE INDEX IF NOT EXISTS deposits_move_to_vault_txid_idx ON deposits(move_to_vault_txid);
CREATE TABLE IF NOT EXISTS deposit_signatures (
    move_to_vault_txid bytea NOT NULL,
    operator_xonly_pk text NOT NULL,
    signatures bytea NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    PRIMARY KEY (move_to_vault_txid, operator_xonly_pk)
);
CREATE TABLE IF NOT EXISTS aggregator_deposit_signer_sigs (
    move_to_vault_txid bytea NOT NULL,
    operator_xonly_pk text NOT NULL,
    signer_xonly_pk text NOT NULL,
    signatures bytea NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    PRIMARY KEY (
        move_to_vault_txid,
        operator_xonly_pk,
        signer_xonly_pk
    )
);
CREATE TABLE IF NOT EXISTS aggregator_deposit_signer_saves (
    move_to_vault_txid bytea NOT NULL,
    operator_xonly_pk text NOT NULL,
    signer_xonly_pk text NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    PRIMARY KEY (
        move_to_vault_txid,
        operator_xonly_pk,
        signer_xonly_pk
    )
);
CREATE TABLE IF NOT EXISTS deposit_finalization_signatures (
    move_to_vault_txid bytea NOT NULL,
    signer_xonly_pk text NOT NULL,
    move_to_vault_signature bytea NOT NULL,
    emergency_stop_signature bytea NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    PRIMARY KEY (move_to_vault_txid, signer_xonly_pk)
);
CREATE TABLE IF NOT EXISTS aggregator_deposit_jobs (
    deposit_id int PRIMARY KEY REFERENCES deposits(deposit_id),
    completed_at timestamp,
    last_error text,
    next_attempt_at timestamp NOT NULL DEFAULT now(),
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS aggregator_deposit_jobs_pending_idx ON aggregator_deposit_jobs(next_attempt_at)
WHERE completed_at IS NULL;
CREATE INDEX IF NOT EXISTS aggregator_deposit_jobs_completed_idx ON aggregator_deposit_jobs(next_attempt_at, deposit_id)
WHERE completed_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS aggregator_deposit_signer_errors (
    deposit_id int NOT NULL REFERENCES deposits(deposit_id),
    operator_xonly_pk text NOT NULL DEFAULT '',
    signer_xonly_pk text NOT NULL,
    operation text NOT NULL,
    error text NOT NULL,
    updated_at timestamp NOT NULL DEFAULT now(),
    PRIMARY KEY (
        deposit_id,
        operator_xonly_pk,
        signer_xonly_pk,
        operation
    )
);
CREATE TABLE IF NOT EXISTS operator_withdrawals (
    deposit_idx int PRIMARY KEY CHECK (deposit_idx >= 0),
    tracked_move_txid bytea NOT NULL CHECK (octet_length(tracked_move_txid) = 32),
    tracked_move_l1_height int NOT NULL CHECK (tracked_move_l1_height >= 0),
    withdrawal_outpoint text NOT NULL,
    payout_detected boolean NOT NULL DEFAULT false,
    replacement_check_done boolean NOT NULL DEFAULT false,
    payout_wallet_outpoint text UNIQUE,
    payout_parent_txid bytea NOT NULL UNIQUE,
    CHECK (
        payout_detected
        OR payout_wallet_outpoint IS NOT NULL
    ),
    CHECK (
        (NOT replacement_check_done)
        OR payout_detected
    )
);
CREATE INDEX IF NOT EXISTS operator_withdrawals_active_idx ON operator_withdrawals(payout_detected, deposit_idx)
WHERE NOT replacement_check_done;
CREATE TABLE IF NOT EXISTS operator_kickoff_move_evidence (
    move_txid bytea PRIMARY KEY CHECK (octet_length(move_txid) = 32),
    deposit_idx int NOT NULL CHECK (deposit_idx >= 0),
    lcp_receipt bytea NOT NULL,
    storage_proof bytea NOT NULL,
    l1_height int NOT NULL CHECK (l1_height >= 0)
);
CREATE TABLE IF NOT EXISTS finalized_block_fetcher_progress (
    consumer_handle text PRIMARY KEY,
    last_processed_height int NOT NULL,
    last_processed_block_hash text NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS state_machines (
    machine_type text NOT NULL,
    machine_key text NOT NULL,
    state_json text NOT NULL,
    -- Highest finalized height whose events are all applied. Each machine advances on its own,
    -- so a machine added late catches up without holding back the others.
    scanned_through int NOT NULL,
    -- Whether this machine watches nothing and will never produce another event. It stops at the
    -- height above, so it is left out of how far the node has scanned.
    is_idle boolean NOT NULL,
    created_at timestamp NOT NULL DEFAULT now(),
    updated_at timestamp NOT NULL DEFAULT now(),
    PRIMARY KEY (machine_type, machine_key)
);
CREATE INDEX IF NOT EXISTS state_machines_scanned_through_idx ON state_machines(scanned_through)
WHERE NOT is_idle;
CREATE TABLE IF NOT EXISTS emergency_stop_sigs (
    move_txid bytea PRIMARY KEY NOT NULL,
    emergency_stop_tx bytea NOT NULL,
    created_at timestamp NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS duties (
    id bigserial PRIMARY KEY,
    payload jsonb NOT NULL,
    attempts int NOT NULL DEFAULT 0,
    next_attempt_at timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS duties_next_attempt_at_idx ON duties (next_attempt_at);
-- Events for the state manager, handled and deleted in id order.
CREATE TABLE IF NOT EXISTS state_manager_events (
    id bigserial PRIMARY KEY,
    payload jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
-- The node that owns this database, recorded by the first node process that starts on it.
CREATE TABLE IF NOT EXISTS node_identity (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    actor text NOT NULL,
    xonly_pk text NOT NULL,
    created_at timestamp NOT NULL DEFAULT now()
);
-- Latest verified Citrea LCP checkpoint, used when the LCP is unavailable or behind.
CREATE TABLE IF NOT EXISTS latest_verified_l2_checkpoint (
    id boolean PRIMARY KEY DEFAULT true CHECK (id),
    l1_height int NOT NULL CHECK (l1_height >= 0),
    l1_block_hash text NOT NULL,
    l2_height bigint NOT NULL CHECK (l2_height >= 0),
    l2_state_root bytea NOT NULL CHECK (octet_length(l2_state_root) = 32),
    lcp_receipt bytea NOT NULL,
    updated_at timestamp NOT NULL DEFAULT now()
);