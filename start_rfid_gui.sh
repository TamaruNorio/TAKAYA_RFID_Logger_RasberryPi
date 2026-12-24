#!/bin/bash

# 製品用GUI起動スクリプト。
# RFID読み取り運転は自動開始しない。

set -u
umask 077

BASE="$(cd -- "$(dirname -- "$0")" && pwd)" || exit 1
PYTHON="$BASE/venv/bin/python"

LOGDIR="$HOME/.takaya_rfid/logs"
STAMP="$(date +%Y%m%d-%H%M%S-%N)"
LOG="$LOGDIR/gui_${STAMP}.log"

export PYTHONUTF8=1
export PYTHONDONTWRITEBYTECODE=1

mkdir -p -m 700 "$LOGDIR" || exit 1

exec >> "$LOG" 2>&1

echo "GUI起動日時: $(date '+%Y-%m-%d %H:%M:%S')"

cd "$BASE" || exit 1

"$PYTHON" -X utf8 -B -u "$BASE/src/rfid_gui.py"
RC=$?

echo "GUI終了コード: $RC"
echo "GUI終了日時: $(date '+%Y-%m-%d %H:%M:%S')"

exit "$RC"
