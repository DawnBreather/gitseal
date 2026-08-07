#!/usr/bin/env bash
# Stands up the local gitseal demo: builds sealdctl + the demo broker, starts the
# broker (real broker + in-process stub GitLab, no cluster, no real secrets), and
# builds a fresh synthetic repo (/tmp/gitseal-demo) sealed against THIS broker run.
#
# Every run mints fresh keys, so the repo is rebuilt each time — a bundle sealed to a
# previous run's keys can't be unsealed by the current broker (SealBundleV4 carries
# unchanged keys verbatim, so a stale prior would poison a re-seal). Idempotent:
# safe to re-run; it kills any prior demo broker first.
#
#   ./demo/setup.sh            # start broker + build repo, print how to drive it
#   source ./demo/env.sh       # (written by this script) load the demo env into a shell
#
# Requires: go, ssh-keygen. Uses ports 8899 (broker). Nothing here is deployed.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${GITSEAL_DEMO_WORK:-/tmp/gitseal-demo}"
BIN="$WORK/bin"
STATE="$WORK/state"
REPO="$WORK/repo"
CACHE="$WORK/cache"
PORT="${GITSEAL_DEMO_PORT:-8899}"
BROKER="http://127.0.0.1:$PORT"

mkdir -p "$BIN" "$STATE"

echo "==> building sealdctl + demoserver"
( cd "$ROOT" && go build -ldflags "-X main.version=v0.1.5" -o "$BIN/sealdctl" ./cmd/sealdctl )
( cd "$ROOT" && go build -o "$BIN/demoserver" ./demo/demoserver )

echo "==> demo SSH key"
if [ ! -f "$STATE/demo_ssh_key" ]; then
  ssh-keygen -t ed25519 -N '' -C 'demo@gitseal' -f "$STATE/demo_ssh_key" >/dev/null
fi

echo "==> (re)starting demo broker on $BROKER"
# kill a PRIOR demo broker by its recorded pid only (never pkill -f, which can match
# and signal the caller's own shell).
if [ -f "$STATE/broker.pid" ]; then
  kill "$(cat "$STATE/broker.pid")" 2>/dev/null || true
  sleep 1
fi
rm -f "$STATE"/recipient.txt "$STATE"/identities.tsv
nohup "$BIN/demoserver" -listen "127.0.0.1:$PORT" -state "$STATE" \
  -ssh-pubkey "$STATE/demo_ssh_key.pub" > "$STATE/broker.log" 2>&1 &
echo $! > "$STATE/broker.pid"
# wait for the broker to write its recipient (readiness)
for _ in $(seq 1 30); do [ -s "$STATE/recipient.txt" ] && break; sleep 0.2; done
RCPT="$(tr -d '\n' < "$STATE/recipient.txt")"
[ -n "$RCPT" ] || { echo "broker failed to start; see $STATE/broker.log"; exit 1; }

echo "==> building fresh demo repo at $REPO (recipient $RCPT)"
rm -rf "$REPO" "$CACHE"
mkdir -p "$REPO/.seald"
( cd "$REPO" && git init -q && git config user.email demo@gitseal && git config user.name demo )
cat > "$REPO/.seald/repo.yaml" <<EOF
# gitseal repo config: the project PUBLIC key is the sole identity;
# per-env topology (clusters, min-levels) lives in the broker registry snapshot.
recipient: $RCPT
EOF

# write the demo env fixtures (placeholder values ONLY — safe to commit + show).
printf 'DATABASE_URL=postgres://demo\nAPI_KEY=demo-key-123\nLOG_LEVEL=info\n' > "$REPO/web.env"
printf 'DATABASE_URL=postgres://demo\nJWT_SECRET=demo-secret\nPORT=8080\n'    > "$REPO/api.env"

# env.sh: source this to drive the demo from any shell.
cat > "$WORK/env.sh" <<EOF
export PATH="$BIN:\$PATH"
export SEALD_BROKER="$BROKER"
export SEALD_HOST="gitlab.example.com"   # generic host for the demo/docs — never the real one
export SEALD_SSH_KEY="$STATE/demo_ssh_key"
export GITLAB_TOKEN="demo-pat"     # the demo Maintainer PAT (stub GitLab)
export XDG_CACHE_HOME="$CACHE"
cd "$REPO"
EOF

# seal the baseline against THIS broker run.
# shellcheck disable=SC1090
source "$WORK/env.sh"
"$BIN/sealdctl" seal --svc web --from web.env >/dev/null
"$BIN/sealdctl" seal --svc api --from api.env >/dev/null
( cd "$REPO" && git add -A && git commit -qm "demo baseline (v4): web + api" )

cat <<EOF

demo ready.
  broker:   $BROKER   (PAT: demo-pat = Maintainer; SSH key registered)
  repo:     $REPO
  drive it: source $WORK/env.sh
            sealdctl tree ; sealdctl env list ; sealdctl unseal --svc web --env prod --name LOG_LEVEL
EOF
