-- The Clementine v0.7 tables and columns that v0.7's migrations (`0001`–`0002`) change, so that
-- they also run on a database that never had v0.7. A v0.7 database already has them, so this
-- changes nothing there.
-- `0003_drop_clementine_v0.7` drops them either way.
CREATE TABLE IF NOT EXISTS bitcoin_syncer (
    id serial PRIMARY KEY,
    height int NOT NULL,
    is_canonical boolean NOT NULL DEFAULT TRUE
);
CREATE TABLE IF NOT EXISTS bitcoin_syncer_txs (txid bytea NOT NULL);
CREATE TABLE IF NOT EXISTS bitcoin_syncer_spent_utxos (txid bytea NOT NULL, vout bigint NOT NULL);
CREATE TABLE IF NOT EXISTS bitcoin_blocks (block_hash text NOT NULL);
CREATE TABLE IF NOT EXISTS bitcoin_syncer_events (
    id serial PRIMARY KEY,
    block_id int NOT NULL
);
CREATE TABLE IF NOT EXISTS bitcoin_syncer_event_handlers (
    consumer_handle text PRIMARY KEY,
    last_processed_event_id int NOT NULL
);
CREATE TABLE IF NOT EXISTS state_manager_status (
    owner_type varchar(100) PRIMARY KEY,
    next_height_to_process int NOT NULL
);
CREATE TABLE IF NOT EXISTS tx_sender_try_to_send_txs (effective_fee_rate bigint);
CREATE TABLE IF NOT EXISTS tx_sender_fee_payer_utxos (fee_payer_txid bytea NOT NULL, vout int NOT NULL);
CREATE TABLE IF NOT EXISTS withdrawals (withdrawal_utxo_vout bigint);
CREATE TABLE IF NOT EXISTS header_chain_proofs (proof bytea);
