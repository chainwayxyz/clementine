# Migrations

For migrations, [SQLx migrate](https://docs.rs/sqlx/latest/sqlx/migrate/index.html) is used.

## Authoritative Schema Definition

The migration files in this folder are the only definition of the core database schema. Read them
to learn the tables, constraints and defaults that a deployment actually gets.

The transaction sender's tables are defined once, in `crates/clementine-tx-sender/migrations`, and
never here.

## Two Owners, One History Per Deployment

An embedded deployment runs both schemas in one database, so `crate::database::embedded_migrator`
merges the sender's migrations and core's into a single history, ordered by version. A standalone
transaction sender owns its database and runs only its own history.

**The schema is forward-only.** There are no `.down.sql` files and nothing reverts a migration; to
undo a change, write a new migration.

**The two folders share one version sequence.** A migration's version is the numeric prefix of its
filename, and the next migration in either folder takes the highest version across both folders
plus one. Each folder therefore holds a subsequence with gaps, which is fine; nothing requires the
versions in one folder to be contiguous. Sharing one sequence keeps version order, the order
migrations are applied and the order they were written all identical, so `_sqlx_migrations` reads
as a history.

Never renumber or delete a released migration, and never edit one that has been applied: the
migrator rejects a database holding a version it cannot find, and compares checksums for versions
it can.

## Upgrading From Clementine v0.7

The history continues v0.7's, so a v0.7 database upgrades without a manual reset:

- `0000_clementine_v0.7_tables` creates the v0.7 tables that v0.7's migrations (`0001`–`0002`)
  change, so that they also run on a fresh database. A v0.7 database already has them.
- `0001_clementine_v0.7` and `0002_unique_fee_payer_outpoint` are v0.7's migrations, copied byte
  for byte so that their checksums match the ones a v0.7 database recorded.
- `0003_drop_clementine_v0.7` drops every v0.7 object, and the v2 schema starts at `0004`.

## How to Add a New Migration File

1. Take the highest version across **both** migration folders and add one
2. Create the `.up.sql` file with that prefix
3. Put it in `core/src/database/migrations`, or in the sender's folder if it defines sender tables

A sender migration runs in both deployments, so it must not reference core's tables: a standalone
sender database does not have them. A core migration only ever runs embedded, so the sender's
tables are always present, but it must not modify them because the sender owns them.

Migrations are applied automatically on startup in `crate::Database::run_schema_script`.

## Example migration file

This one alters a sender table, so it belongs to the sender's folder. The highest version across
both folders is currently 5, so it takes 6.

`crates/clementine-tx-sender/migrations/0006_add_sent_block_id.up.sql`

```sql
ALTER TABLE tx_sender_try_to_send_txs
ADD COLUMN IF NOT EXISTS sent_block_id INT DEFAULT NULL;
```

## Testing Migrations Locally

An embedded database holds the composed history, so no single folder describes it. Pointing
[sqlx-cli](https://crates.io/crates/sqlx-cli) at either folder there fails with `VersionMissing`,
because the other owner's applied versions are absent from the source you gave it. That rejection
is deliberate: it is what stops a partial history from being applied.

Test the composed history the way startup builds it, through `crate::database::embedded_migrator`:

```bash
cargo test -p clementine-core --lib database::migration_tests
```

`embedded_and_standalone_agree_on_sender_schema` initializes a fresh embedded database, re-runs the
history to check that a restart applies nothing, initializes a standalone sender database
separately, and compares every public object that database created (except `_sqlx_migrations`) to
the same names on embedded. Extra objects on embedded are core's.

sqlx-cli remains usable against a database that only ever had one owner's history applied, such as
a standalone transaction-sender deployment:

```bash
cargo install sqlx-cli --no-default-features --features postgres
sqlx migrate run --source crates/clementine-tx-sender/migrations
```

Running it for core requires putting all migrations in the same folder.
