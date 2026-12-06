#!/usr/bin/env bash
# Sandboxed IronSeal wrapper for FTL: Faster Than Light (Multiverse / Hyperspace).
# Uses an isolated XDG_DATA_HOME so ~/.local/share/FasterThanLight/ is NEVER modified.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FTL_DIR="$HOME/.local/share/Steam/steamapps/common/FTL Faster Than Light"
FTL_BIN="$FTL_DIR/data/FTL"
SANDBOX="${IRONSEAL_FTL_SANDBOX:-$REPO_ROOT/.ftl-sandbox}"
USE_HW="${IRONSEAL_HW_TPM:-0}"

if [[ ! -x "$FTL_BIN" ]]; then
  echo "FTL binary not found at: $FTL_BIN" >&2
  exit 1
fi

mkdir -p "$SANDBOX/xdg/FasterThanLight" "$SANDBOX/broker" "$SANDBOX/sealed" "$SANDBOX/swtpm"

# Seed sandbox settings/profile once (never touches real continue.sav).
for f in settings.ini hs_mv_prof.sav hs_mv_version.sav; do
  if [[ -f "$HOME/.local/share/FasterThanLight/$f" && ! -f "$SANDBOX/xdg/FasterThanLight/$f" ]]; then
    cp "$HOME/.local/share/FasterThanLight/$f" "$SANDBOX/xdg/FasterThanLight/$f"
  fi
done

TARGET="$SANDBOX/xdg/FasterThanLight/hs_mv_continue.sav"
SOCK="$SANDBOX/swtpm/swtpm.sock"
CTRL="$SANDBOX/swtpm/swtpm.ctrl"
SWTPM_PID=""

cleanup() {
  if [[ -n "$SWTPM_PID" ]]; then
    kill "$SWTPM_PID" 2>/dev/null || true
    wait "$SWTPM_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

TPM_FLAGS=()
if [[ "$USE_HW" == "1" ]]; then
  TPM_FLAGS=(--hw-tpm --nv-index 0x01807F02)
else
  rm -f "$SOCK" "$CTRL"
  swtpm socket --tpm2 \
    --tpmstate "dir=$SANDBOX/swtpm" \
    --server "type=unixio,path=$SOCK" \
    --ctrl "type=unixio,path=$CTRL" \
    --flags not-need-init,startup-clear &
  SWTPM_PID=$!
  for _ in $(seq 1 50); do
    [[ -S "$SOCK" ]] && break
    sleep 0.05
  done
  TPM_FLAGS=(--swtpm-sock "$SOCK" --nv-index 0x01800701)
fi

echo "[ironseal-ftl] Sandbox: $SANDBOX"
echo "[ironseal-ftl] Protected target: $TARGET"
echo "[ironseal-ftl] Sealed store: $SANDBOX/sealed"

LD_LIBRARY_PATH="$FTL_DIR/data/amd64:$FTL_DIR/data:${LD_LIBRARY_PATH:-}" \
XDG_DATA_HOME="$SANDBOX/xdg" \
  "$REPO_ROOT/bin/ironseal" wrap \
  "${TPM_FLAGS[@]}" \
  --broker-dir "$SANDBOX/broker" \
  --save-dir "$SANDBOX/sealed" \
  --target "$TARGET" \
  --workdir "$FTL_DIR/data" \
  --mode policynv \
  --epoch-k "${IRONSEAL_EPOCH_K:-1}" \
  --alg "${IRONSEAL_ALG:-xchacha20-poly1305}" \
  --json \
  -- "$FTL_BIN" "$@" | tee "$REPO_ROOT/results/ftl_session.json"
