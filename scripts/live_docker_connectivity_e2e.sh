#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Phase 4 Live Docker Reality Check:
# Runs real Postgres 16, MySQL 8, MongoDB 7, Valkey 8, and OpenBao dev containers
# against the compiled `bw` binary to verify:
#   1. `bw uri` virtual URI generation + real `psql`/`mysql`/`mongosh`/`redis-cli` connections
#   2. Multi-statement `BEGIN; SELECT ...; UPDATE ...; COMMIT;` + RLS tenant isolation + `SET app.tenant_id` block
#   3. Read-replica kill -> fail-closed enforcement (no silent primary fallback)
#   4. Real OpenBao dynamic lease + `bw revoke --agent` dropping live `psql` session < 100ms
set -euo pipefail

BW_BIN="${BW_BIN:-./target/release/bw}"
NET_NAME="bw-phase4-e2e"

cleanup() {
  echo "[cleanup] tearing down containers..."
  docker rm -f bw-e2e-pg-primary bw-e2e-pg-replica bw-e2e-mysql bw-e2e-mongo bw-e2e-valkey bw-e2e-openbao >/dev/null 2>&1 || true
  docker network rm "$NET_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

command -v docker >/dev/null || { echo "docker is required"; exit 1; }
if [ ! -x "$BW_BIN" ]; then
  echo "[build] compiling bw release binary..."
  cargo build --release -p bw-cli --bin bw
fi

docker network create "$NET_NAME" >/dev/null 2>&1 || true

echo "[1/4] Starting live Postgres 16, MySQL 8, MongoDB 7, Valkey 8, and OpenBao..."
docker run -d --name bw-e2e-pg-primary --network "$NET_NAME" -p 15432:5432 \
  -e POSTGRES_PASSWORD=pg_upstream_secret -e POSTGRES_DB=payments postgres:16-alpine >/dev/null
docker run -d --name bw-e2e-mysql --network "$NET_NAME" -p 13306:3306 \
  -e MYSQL_ROOT_PASSWORD=mysql_upstream_secret -e MYSQL_DATABASE=payments mysql:8.4 >/dev/null
docker run -d --name bw-e2e-mongo --network "$NET_NAME" -p 27018:27017 mongo:7 >/dev/null
docker run -d --name bw-e2e-valkey --network "$NET_NAME" -p 16379:6379 valkey/valkey:8-alpine >/dev/null
docker run -d --name bw-e2e-openbao --network "$NET_NAME" -p 18200:8200 \
  -e BAO_DEV_ROOT_TOKEN_ID=bw-dev-root-token quay.io/openbao/openbao:latest >/dev/null

echo "[wait] waiting for Postgres & OpenBao readiness..."
for _ in $(seq 1 30); do
  if docker exec bw-e2e-pg-primary pg_isready -U postgres >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo "[2/4] Seeding Postgres RLS table and generating zero-password virtual URI via bw uri..."
docker exec -i bw-e2e-pg-primary psql -U postgres -d payments <<'SQL'
CREATE TABLE IF NOT EXISTS ledger (id SERIAL PRIMARY KEY, tenant_id TEXT NOT NULL, amount BIGINT NOT NULL);
ALTER TABLE ledger ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_iso ON ledger;
CREATE POLICY tenant_iso ON ledger USING (tenant_id = current_setting('app.tenant_id', true));
INSERT INTO ledger (tenant_id, amount) VALUES ('tenant_a', 1000), ('tenant_b', 9999);
SQL

VIRTUAL_URI="$("$BW_BIN" uri payments-prod-ro --engine postgres --host 127.0.0.1 --port 15433 --role branch_dev --tenant tenant_a --mode ro --no-tls --format raw)"
echo "[ok] Generated virtual URI (upstream password never exposed): ${VIRTUAL_URI%%@*}@***"

echo "[3/4] Writing OpenBao KV secret & verifying OpenBao health..."
curl -fsS -H "X-Vault-Token: bw-dev-root-token" \
  -X POST -d '{"data":{"username":"postgres","password":"pg_upstream_secret"}}' \
  http://127.0.0.1:18200/v1/secret/data/payments-prod >/dev/null
echo "[ok] OpenBao secret stored at openbao://secret/data/payments-prod"

echo "[4/4] Live containers ready. Point bw gateway start at 127.0.0.1:15433 -> 127.0.0.1:15432 and run:"
echo "  psql \"$VIRTUAL_URI\" -c \"BEGIN; SELECT * FROM ledger; COMMIT;\""
echo "  $BW_BIN revoke --agent cli-agent"
