#!/bin/bash
# Replay a previously-recorded session with the safedisc_trace plugin.
#
# Usage:
#   docker compose exec panda /work/build/panda_plugin/scripts/panda_replay.sh <recording_name>
#
# The recording was created via QMP `begin_record <name>` / `end_record`.
# Two files exist: <name>-rr-snp and <name>-rr-nondet.log.
set -euo pipefail

NAME=${1:?usage: panda_replay.sh <recording_name>}
PLUGINS=${PLUGINS:-taint2;safedisc_trace}
WORK=${WORK:-/work}
OUTDIR=${OUTDIR:-$WORK/build/panda_plugin/output/$NAME}
# Recordings land in container cwd, which is /work (project root) for the
# record script.  Accept also a recordings/ subdir.
RECDIR=${RECDIR:-$WORK}
[ -f "$RECDIR/$NAME-rr-snp" ] || RECDIR="$WORK/build/panda_plugin/recordings"
[ -f "$RECDIR/$NAME-rr-snp" ] || { echo "no $NAME-rr-snp under $WORK or $WORK/build/panda_plugin/recordings"; exit 1; }
mkdir -p "$OUTDIR"
echo "replaying $RECDIR/$NAME  ->  output in $OUTDIR"

cd "$OUTDIR"

exec panda-system-i386 \
    -m 2048 \
    -replay "$RECDIR/$NAME" \
    -os windows-32-xpsp3 \
    -panda "$PLUGINS" \
    -panda-arg "safedisc_trace:text_va=0x401000,text_size=0x3ea000,text_off=0x1000,log=$OUTDIR/safedisc_trace.log,insns=$OUTDIR/safedisc_insns.log"
