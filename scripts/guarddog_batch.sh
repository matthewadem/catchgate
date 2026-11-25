#!/usr/bin/env bash
# GuardDog baseline: scan every package in a corpus dir (package dirs or .tgz).
# Usage: ./scripts/guarddog_batch.sh corpus/malicious results/guarddog_malicious.csv
# Columns: package (file name without .tgz), guarddog_flag (number of risks, or
# ERROR when GuardDog produced no result), first_rule.
set -uo pipefail
export PATH="$HOME/.local/bin:$PATH"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="${1:?usage: guarddog_batch.sh <corpus-dir> <out-csv>}"
OUT="${2:?usage: guarddog_batch.sh <corpus-dir> <out-csv>}"
case "$OUT" in /*) OUTF="$OUT" ;; *) OUTF="$ROOT/$OUT" ;; esac
case "$DIR" in /*) DIRF="$DIR" ;; *) DIRF="$ROOT/$DIR" ;; esac
mkdir -p "$(dirname "$OUTF")"
echo "package,guarddog_flag,first_rule" > "$OUTF"
COUNT=0
for D in "$DIRF"/*/ "$DIRF"/*.tgz; do
  [ -e "$D" ] || continue
  COUNT=$((COUNT+1))
  NAME=$(basename "$D"); NAME=${NAME%.tgz}
  TXT=$(guarddog npm scan "$D" 2>/dev/null)
  # A finished scan opens with "Scanning <pkg>, found N risk(s)." or
  # "No risks found in <pkg>". Anything else means GuardDog did not finish,
  # which is never recorded as clean.
  if echo "$TXT" | grep -qE "^(Scanning |No risks found in )"; then
    N=$(echo "$TXT" | grep -oE "found [0-9]+ risks?" | grep -oE "[0-9]+" | head -1)
    if [ -n "$N" ]; then
      # "found 1 risk." is singular; matching only "risks" records those as clean.
      RULE=$(echo "$TXT" | grep -oE "threat\.[a-zA-Z._-]+" | head -1)
      echo "$NAME,$N,${RULE:-unspecified}" >> "$OUTF"; echo "  $NAME: $N risk(s)"
    else
      echo "$NAME,0," >> "$OUTF"; echo "  $NAME: clean"
    fi
  else
    echo "$NAME,ERROR," >> "$OUTF"; echo "  $NAME: ERROR"
  fi
done
echo "--- GuardDog baseline complete: $COUNT packages -> $OUTF ---"
