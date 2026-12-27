#!/bin/bash
# Guarded remote run of a probe command on itx.lan.
#
# Safety (the Mac hung twice on unbounded QEMU log I/O):
#   - hard `timeout` wrapper (RUN_TIMEOUT, default 240s)
#   - log watchdog: kills qemu-system-hexagon if .scratch logs exceed
#     200MB total (LOG_MAX_KB)
#   - nice/ionice so the box stays usable
#
# Usage:
#   REMOTE_HOST=yukari@itx.lan DBX=mycontainer ./remote_run.sh \
#       'C4_SO=... C4_IOPT=1 python3 tools/qemu-oracle/c4_probe.py'
#
# DBX: distrobox container name (optional; empty = host shell).
set -euo pipefail
HOST=${REMOTE_HOST:-yukari@itx.lan}
DEST=${REMOTE_DIR:-aptxl}
DBX=${DBX:-}
RUN_TIMEOUT=${RUN_TIMEOUT:-240}
LOG_MAX_KB=${LOG_MAX_KB:-204800}
CMD="$*"

# inner script runs on the remote; heredoc is quoted to keep $ local-safe
REMOTE_SCRIPT=$(cat <<'EOS'
set -u
DEST="__DEST__"
TO=__TO__
LMAX=__LMAX__
cd "$DEST/repo" || exit 1
export LLVM_BIN="${LLVM_BIN:-}"
[ -z "$LLVM_BIN" ] && for c in /usr/lib/llvm-*/bin /usr/lib/llvm; do
  [ -d "$c" ] && export LLVM_BIN="$c" && break
done
command -v qemu-system-hexagon >/dev/null 2>&1 || {
  for p in /usr/bin /usr/local/bin "$HOME/.local/bin"; do
    [ -x "$p/qemu-system-hexagon" ] && export QEMU_HEXAGON="$p/qemu-system-hexagon" && break
  done
}
export C4_SO="${C4_SO:-$DEST/vendor/libaptXAdaptiveEnc3.so}"
( # log watchdog
  end=$((SECONDS + TO + 10))
  while [ $SECONDS -lt $end ]; do
    sz=$(du -sk .scratch/*.log 2>/dev/null | awk '{s+=$1} END {print s+0}')
    if [ "$sz" -gt "$LMAX" ]; then
      pkill -f qemu-system-hexagon 2>/dev/null
      echo "LOG_GUARD_KILL (${sz}KB)"
      break
    fi
    sleep 2
  done
) &
WD=$!
timeout "$TO" nice -n 10 bash -c "__CMD__"
RC=$?
kill $WD 2>/dev/null
wait $WD 2>/dev/null
exit $RC
EOS
)

REMOTE_SCRIPT=${REMOTE_SCRIPT//__DEST__/$DEST}
REMOTE_SCRIPT=${REMOTE_SCRIPT//__TO__/$RUN_TIMEOUT}
REMOTE_SCRIPT=${REMOTE_SCRIPT//__LMAX__/$LOG_MAX_KB}
REMOTE_SCRIPT=${REMOTE_SCRIPT//__CMD__/$CMD}

if [ -n "$DBX" ]; then
  ssh -o BatchMode=yes -o ConnectTimeout=8 "$HOST" \
    "distrobox-enter -n $DBX -- bash -c $(printf '%q' "$REMOTE_SCRIPT")"
else
  ssh -o BatchMode=yes -o ConnectTimeout=8 "$HOST" \
    "bash -c $(printf '%q' "$REMOTE_SCRIPT")"
fi
