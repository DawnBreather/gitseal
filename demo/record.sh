#!/usr/bin/env bash
# Regenerates the per-case sealdctl GIFs in docs/gif/ from scratch, against the
# synthetic local demo (demo/setup.sh). Reproducible: fresh keys, fresh repo, no
# real hosts/keys/secrets — every value on screen is a placeholder.
#
#   ./demo/record.sh
#
# Requires: go, ssh-keygen, and VHS (github.com/charmbracelet/vhs) + ttyd + ffmpeg
# on PATH. Installs GIFs into docs/gif/<case>.gif.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="${GITSEAL_DEMO_WORK:-/tmp/gitseal-demo}"
TAPES="$WORK/tapes"
OUT="$ROOT/docs/gif"
RC="$WORK/recordrc.sh"

command -v vhs >/dev/null || { echo "vhs not found (github.com/charmbracelet/vhs)"; exit 1; }

echo "==> setting up the local demo (broker + synthetic repo)"
GITSEAL_DEMO_WORK="$WORK" bash "$ROOT/demo/setup.sh" >/dev/null

mkdir -p "$TAPES" "$OUT"

# a clean recording shell: minimal prompt, load the demo env, quiet the terminal.
cat > "$RC" <<EOF
export PS1='\$ '
export TERM=xterm-256color
source "$WORK/env.sh"
clear
EOF

hdr() { # gif height
  printf '%s\n' \
    "Output \"$OUT/$1.gif\"" 'Set Shell "bash"' 'Set Width 1080' \
    "Set Height $2" 'Set FontSize 17' 'Set Theme "Dracula"' 'Set Padding 14' \
    'Set TypingSpeed 42ms' 'Hide' "Type \"source $RC\"" 'Enter' 'Show' 'Sleep 400ms'
}
cmd() { printf 'Type "%s"\nEnter\nSleep %s\n' "$1" "${2:-1800ms}"; }

{ hdr version 200;       cmd "sealdctl version"; }                                       > "$TAPES/version.tape"
{ hdr doctor 440;        cmd "sealdctl doctor" 2600ms; }                                 > "$TAPES/doctor.tape"
{ hdr tree 320;          cmd "sealdctl tree" 2200ms; }                                   > "$TAPES/tree.tape"
{ hdr verify 260;        cmd "sealdctl verify" 1800ms; }                                 > "$TAPES/verify.tape"
{ hdr verify-strict 260; cmd "sealdctl verify --strict" 1800ms; }                        > "$TAPES/verify-strict.tape"
{ hdr env 280;           cmd "sealdctl env list" 2200ms; }                               > "$TAPES/env.tape"
{ hdr unseal 260;        cmd "sealdctl unseal --svc web --env prod --name LOG_LEVEL" 2600ms; } > "$TAPES/unseal.tape"
{
  hdr seal 400
  cmd "cat web.env" 900ms
  cmd "printf 'DATABASE_URL=postgres://demo\\nAPI_KEY=demo-key-123\\nLOG_LEVEL=debug\\nFEATURE_X=on\\n' > web.env" 700ms
  cmd "sealdctl seal --svc web --env staging --from web.env" 2400ms
  cmd "git checkout -- . 2>/dev/null" 500ms
} > "$TAPES/seal.tape"
{
  hdr reseal 420
  cmd "sealdctl reseal --svc web --env staging --rotate API_KEY --from web.env" 2600ms
  cmd "git checkout -- . 2>/dev/null" 500ms
} > "$TAPES/reseal.tape"

echo "==> rendering GIFs into $OUT"
for t in version doctor tree verify verify-strict env unseal seal reseal; do
  echo "   - $t"
  vhs "$TAPES/$t.tape" >/dev/null 2>&1
done
echo "done. GIFs in $OUT"
