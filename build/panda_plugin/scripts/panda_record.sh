#!/bin/bash
# Boot the XP guest under PANDA (TCG-only, no KVM) with the existing project
# disks attached.  Run INSIDE the panda docker container.
#
# Disks (from project root, mounted at /work):
#   winxp.img    -- raw 4 GB XP boot disk
#   shared.img   -- raw 512 MB FAT transfer disk
#   bw.iso       -- Black & White CDROM
#
# Exposes:
#   - VNC on 0.0.0.0:5900 (mapped to host 5900)
#   - QMP on 0.0.0.0:4444 (mapped to host 4444)
#   - QEMU monitor on stdio (use docker compose exec ... -it for interactive)
set -euo pipefail

WORK=${WORK:-/work}
MEM=${MEM:-2048}

XP_IMG="$WORK/winxp.img"
SHARED_IMG="$WORK/shared.img"
ISO="$WORK/bw.iso"

[ -f "$XP_IMG" ]    || { echo "missing $XP_IMG"; exit 1; }

ARGS=(
    -m "$MEM"
    -drive file="$XP_IMG",format=raw,if=ide,index=0
    -vnc 0.0.0.0:0
    -qmp tcp:0.0.0.0:4444,server,nowait
    -monitor stdio
    -os windows-32-xpsp3
)

if [ -f "$SHARED_IMG" ]; then
    ARGS+=(-drive file="$SHARED_IMG",format=raw,if=ide,index=1)
    echo "Attached shared disk: $SHARED_IMG (as second IDE drive)"
fi

if [ -f "$ISO" ]; then
    ARGS+=(-drive file="$ISO",format=raw,if=ide,index=2,media=cdrom,readonly=on)
    echo "Attached CDROM: $ISO"
fi

echo "Starting PANDA on guest..."
exec panda-system-i386 "${ARGS[@]}"
