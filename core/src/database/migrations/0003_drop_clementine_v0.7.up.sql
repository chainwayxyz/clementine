-- Drops every object a Clementine v0.7 deployment created, so that the v2 schema starts from an
-- empty database. On a fresh database this only drops the tables `0000_clementine_v0.7_tables`
-- created.
--
-- The lists hold everything any revision of `schema.sql` from v0.6.x through v0.7 created; a
-- missing object is skipped. Triggers and indexes go with their tables.
DROP TABLE IF EXISTS
    bitcoin_blocks,
    bitcoin_syncer,
    bitcoin_syncer_event_handlers,
    bitcoin_syncer_events,
    bitcoin_syncer_spent_utxos,
    bitcoin_syncer_txs,
    bitvm_setups,
    current_round_index,
    deposit_signatures,
    deposits,
    emergency_stop_sigs,
    funding_utxos,
    header_chain_proofs,
    lcp_for_asserts,
    lcp_input_for_asserts,
    lcp_receipts_for_asserts,
    operator_bitvm_winternitz_public_keys,
    operator_winternitz_public_keys,
    operators,
    operators_challenge_ack_hashes,
    state_machines,
    state_manager_status,
    tx_sender_activate_try_to_send_outpoints,
    tx_sender_activate_try_to_send_txids,
    tx_sender_cancel_try_to_send_outpoints,
    tx_sender_cancel_try_to_send_txids,
    tx_sender_debug_sending_state,
    tx_sender_debug_submission_errors,
    tx_sender_fee_payer_utxos,
    tx_sender_rbf_txids,
    tx_sender_try_to_send_txs,
    unspent_kickoff_signatures,
    used_kickoff_connectors,
    verifier_public_keys,
    watchtower_xonly_public_keys,
    withdrawals
CASCADE;

DROP FUNCTION IF EXISTS
    update_activate_outpoints_seen_block_id(),
    update_activate_txids_seen_block_id(),
    update_cancel_outpoints_seen_block_id(),
    update_cancel_txids_seen_block_id()
CASCADE;

-- v2 creates `fee_paying_type` only if it is missing, with more labels than v0.7's.
DROP TYPE IF EXISTS bitcoin_syncer_event_type, fee_paying_type CASCADE;

-- v0.7 verifiers created the `pgmq` schema from `pgmq.sql` unless pgmq was installed as an
-- extension. An extension is left in place: an administrator installed it, and v2 does not use it.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pgmq') THEN
        DROP SCHEMA IF EXISTS pgmq CASCADE;
    END IF;
END $$;
