#!/bin/bash
# Sync aptXL repo + vendor binaries to the remote QEMU box.
# Usage: VENDOR_DIR=/path/to/vendor REMOTE_HOST=user@host REMOTE_DIR=~/aptxl ./remote_sync.sh
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
# Directory holding the user-supplied vendor libraries (never committed).
VENDOR=${VENDOR_DIR:?set VENDOR_DIR to the directory with libaptXAdaptiveEnc3.so}
HOST=${REMOTE_HOST:-yukari@itx.lan}
DEST=${REMOTE_DIR:-aptxl}

ssh -o BatchMode=yes -o ConnectTimeout=8 "$HOST" "mkdir -p $DEST/vendor $DEST/repo"
rsync -az --delete \
  --exclude 'target/' --exclude '*.log' --exclude '__pycache__/' \
  -e "ssh -o BatchMode=yes -o ConnectTimeout=8" \
  "$REPO/" "$HOST:$DEST/repo/"
scp -o BatchMode=yes -o ConnectTimeout=8 \
  "$VENDOR/libaptXAdaptiveEnc3.so" \
  "$VENDOR/aptx_adaptive_enc_module.so.1" \
  "$HOST:$DEST/vendor/"
ssh -o BatchMode=yes "$HOST" "ls $DEST/vendor/ && du -sh $DEST/repo"
echo SYNC_OK
