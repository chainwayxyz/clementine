#!/usr/bin/env bash
set -euo pipefail

# Dumps databases for tests that failed, or that were still running when the
# job was cancelled. Passing tests are skipped.
# Locally, use a command like this to import the db (it will overwrite your own dbs with same name):
# PGPASSWORD=clementine psql -h localhost -p 5432 -U clementine -f db_dump_operator_transfer_to_btc_wallet.sql


if [[ $# -lt 2 ]]; then
  echo "Usage: $0 <output-dir> <log-file> [<log-file>...]" >&2
  exit 1
fi

output_dir="$1"
shift

mkdir -p "${output_dir}"

existing_logs=()
for log_file in "$@"; do
  if [[ -f "${log_file}" ]]; then
    existing_logs+=("${log_file}")
  else
    echo "Log file not found (skipping): ${log_file}"
  fi
done

if [[ ${#existing_logs[@]} -eq 0 ]]; then
  echo "No log files found."
  exit 0
fi

list_dbs() {
  docker run --rm --network host -e PGPASSWORD=clementine postgres:latest \
    psql -h localhost -p 5432 -U clementine -d postgres -At \
    -c "$1" || true
}

dump_db() {
  local label="$1"
  local db="$2"
  echo "Dumping DB: ${db}"
  docker run --rm --network host -e PGPASSWORD=clementine postgres:latest \
    pg_dump -h localhost -p 5432 -U clementine -d "${db}" --clean --if-exists -C \
    >> "${output_dir}/db_dump_${label}.sql"
}

passed=$(sed -n -E 's/^test (.*) \.\.\. ok$/\1/p' "${existing_logs[@]}" \
  | awk -F'::' '{print $NF}' \
  | sort -u)

# libtest prints nothing when a test starts, so the logs cannot name tests that
# were still running when the job was cancelled. Each test creates databases
# named `<test>` or `<test>_<actor><index>`, so dump every database that no
# passing test owns.
dbs=$(list_dbs "select datname from pg_database where not datistemplate and datname not in ('postgres', 'clementine') order by datname;")

dumped=0
for db in ${dbs}; do
  test_name=$(sed -E 's/_[vwoa][0-9]+$//' <<< "${db}")
  if grep -Fxq -e "${test_name}" -e "${db}" <<< "${passed}"; then
    continue
  fi
  dump_db "${test_name}" "${db}"
  dumped=1
done

if [[ ${dumped} -eq 0 ]]; then
  echo "No databases of failed or cancelled tests found."
fi
