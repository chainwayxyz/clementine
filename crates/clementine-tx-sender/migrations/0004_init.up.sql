-- TxSender standalone schema (owned by clementine-tx-sender).
--
-- This migration is intended for standalone txsender deployments, and is written
-- to be idempotent (CREATE IF NOT EXISTS) so repeated startups are safe.
-- fee_paying_type enum used by txsender tables
DO $$ BEGIN IF NOT EXISTS (
    SELECT 1
    FROM pg_type
    WHERE typname = 'fee_paying_type'
) THEN CREATE TYPE fee_paying_type AS ENUM ('cpfp', 'rbf', 'rbf_wtxid_grind', 'nofunding');
END IF;
END $$;
-- Transactions that are needed to be fee bumped
CREATE TABLE IF NOT EXISTS tx_sender_try_to_send_txs (
    id SERIAL PRIMARY KEY,
    raw_tx BYTEA NOT NULL,
    tx_metadata TEXT,
    fee_paying_type fee_paying_type NOT NULL,
    effective_fee_rate BIGINT,
    txid BYTEA NOT NULL,
    -- first observed chain height when tx was seen confirmed (used for finality tracking)
    seen_at_height INT,
    -- explicit finality flag: TRUE once this row is terminal by finality depth
    is_finalized BOOLEAN NOT NULL DEFAULT FALSE,
    last_bump_block_height INT DEFAULT NULL,
    -- active-chain height where one of this tx's inputs was spent by another tx
    input_spent_at_height INT DEFAULT NULL,
    latest_active_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    rbf_signing_info TEXT,
    UNIQUE (txid)
);
CREATE INDEX IF NOT EXISTS tx_sender_try_to_send_txs_active_idx ON tx_sender_try_to_send_txs(id)
WHERE is_finalized = FALSE OR seen_at_height IS NULL;
CREATE TABLE IF NOT EXISTS tx_sender_rbf_txids (
    insertion_order SERIAL NOT NULL,
    id INT NOT NULL REFERENCES tx_sender_try_to_send_txs(id),
    txid BYTEA NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id, txid)
);
CREATE INDEX IF NOT EXISTS tx_sender_rbf_txids_txid_idx ON tx_sender_rbf_txids(txid);
CREATE TABLE IF NOT EXISTS tx_sender_fee_payer_utxos (
    id SERIAL PRIMARY KEY,
    -- null for first created tx, then the id of first created tx for all replacements
    replacement_of_id INT REFERENCES tx_sender_fee_payer_utxos(id),
    bumped_id INT NOT NULL REFERENCES tx_sender_try_to_send_txs(id),
    fee_payer_txid BYTEA NOT NULL,
    vout INT NOT NULL,
    amount BIGINT NOT NULL,
    -- first observed chain height when fee payer tx was seen confirmed (used for finality tracking)
    seen_at_height INT,
    -- explicit finality flag: TRUE only when confirmations >= finality_depth from RPC
    is_finalized BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    -- if set to true, all replacements of this fee payer utxo are evicted
    is_evicted BOOLEAN NOT NULL DEFAULT FALSE,
    UNIQUE (fee_payer_txid, vout)
);
CREATE INDEX IF NOT EXISTS tx_sender_fee_payer_utxos_bumped_id_idx ON tx_sender_fee_payer_utxos(bumped_id);
CREATE INDEX IF NOT EXISTS tx_sender_fee_payer_utxos_replacement_of_id_idx ON tx_sender_fee_payer_utxos(replacement_of_id)
WHERE replacement_of_id IS NOT NULL;
-- Outputs locked to the tx-sender key that nothing will spend any more: fee payers of
-- finalized rows and dropped Citrea commit outputs. The sweep sends them back to the
-- wallet and deletes a row once the output's spend is final, or once the creating tx
-- has stayed unknown for too long.
CREATE TABLE IF NOT EXISTS tx_sender_released_outputs (
    txid BYTEA NOT NULL,
    vout INT NOT NULL,
    -- taproot merkle root tweaking the tx-sender key, NULL for key-only outputs
    merkle_root BYTEA,
    released_at TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (txid, vout)
);
CREATE TABLE IF NOT EXISTS tx_sender_activate_try_to_send_txids (
    activated_id INT NOT NULL REFERENCES tx_sender_try_to_send_txs(id),
    txid BYTEA NOT NULL,
    timelock BIGINT NOT NULL,
    -- first observed chain height when this txid was seen confirmed (used for finality tracking)
    seen_at_height INT,
    -- explicit finality flag: TRUE only when confirmations >= finality_depth from RPC
    is_finalized BOOLEAN NOT NULL DEFAULT FALSE,
    -- whether the activation txid is currently present in the mempool
    in_mempool BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    PRIMARY KEY (activated_id, txid)
);
CREATE INDEX IF NOT EXISTS tx_sender_activate_try_to_send_txids_txid_idx ON tx_sender_activate_try_to_send_txids(txid);
-- Citrea raw transaction queue for DA payloads.
--
-- Each logical request is grouped by `insertion_id`. For non-chunked payloads
-- there is a single row. For chunked payloads, multiple chunk rows plus a
-- single aggregate row share the same `insertion_id`.
--
-- `body_hash` is globally unique (when non-NULL) to avoid queuing duplicate
-- logical payloads. For chunked BatchProof requests, the aggregate row stores
-- the hash of the original full proof and chunk rows leave this NULL.
CREATE SEQUENCE IF NOT EXISTS tx_sender_citrea_raw_tx_insertion_id_seq;
CREATE TABLE IF NOT EXISTS tx_sender_citrea_raw_tx_queue (
    id BIGSERIAL PRIMARY KEY,
    -- Group identifier shared across all rows belonging to the same RawTxData
    -- request (chunks and aggregate).
    insertion_id BIGINT NOT NULL DEFAULT nextval('tx_sender_citrea_raw_tx_insertion_id_seq'),
    -- Numeric transaction kind as defined by `CommitRevealKind::as_u16`.
    transaction_kind SMALLINT NOT NULL,
    -- Raw body bytes. Non-NULL for all non-aggregate rows; NULL for the
    -- aggregate placeholder row.
    body BYTEA,
    -- Optional hash used for deduplication. Usually hashes `body`; for chunked
    -- BatchProof aggregate rows it hashes the original full proof body.
    body_hash BYTEA,
    -- Optional commit outpoint once known (format: "txid:vout").
    commit_outpoint TEXT,
    -- Optional link to a tx_sender_try_to_send_txs row once it exists.
    try_to_send_id INT REFERENCES tx_sender_try_to_send_txs(id),
    -- Whether the aggregate row has been finalized and should no longer be processed.
    aggregate_finalized BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT NOW(),
    UNIQUE (body_hash)
);
CREATE INDEX IF NOT EXISTS tx_sender_citrea_raw_tx_queue_insertion_id_idx ON tx_sender_citrea_raw_tx_queue(insertion_id);
CREATE INDEX IF NOT EXISTS tx_sender_citrea_raw_tx_queue_try_to_send_id_idx ON tx_sender_citrea_raw_tx_queue(try_to_send_id);
CREATE INDEX IF NOT EXISTS tx_sender_citrea_raw_tx_queue_pending_commit_idx ON tx_sender_citrea_raw_tx_queue(created_at)
WHERE commit_outpoint IS NULL AND body IS NOT NULL;
CREATE INDEX IF NOT EXISTS tx_sender_citrea_raw_tx_queue_pending_aggregate_idx ON tx_sender_citrea_raw_tx_queue(transaction_kind, created_at)
WHERE aggregate_finalized = FALSE;
CREATE TABLE IF NOT EXISTS tx_sender_sync_state (
    -- Singleton row constraint
    id INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    synced_height INT NOT NULL DEFAULT 0,
    updated_at TIMESTAMP NOT NULL DEFAULT NOW()
);
