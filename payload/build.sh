#!/usr/bin/env bash
# Cross-compile Sony ZV-E1 (aarch64 Linux, glibc 2.25, -nostdlib) shared objects with Zig.
#
# Usage:
#   ./build.sh                                             # takeover_probe.so, STAGE=1 (read-only)
#   STAGE=2 ./build.sh                                     # BSA owner check + ENABLE/REGISTER + restore
#   STAGE=3 GIMBAL_MAC=aa:bb:cc:dd:ee:ff ./build.sh        # BLE connect + optional read-only ping
#   STAGE=4 GIMBAL_MAC=aa:bb:cc:dd:ee:ff C2_TOGGLE=1 ACTIVE_TRACK_MENU=1 RUN_SECONDS=1800 ./payload/build.sh
#   ./build.sh af_inspect                                  # read-only AF/memory diagnostic probe
set -euo pipefail

ZIG="${ZIG:-zig}"
cd "$(dirname "$0")"

TARGET="${1:-probe}"
STAGE="${STAGE:-1}"
EXTRA=(-DSTAGE="${STAGE}")

if [ "${STAGE}" -ge 3 ]; then
  : "${GIMBAL_MAC:?set GIMBAL_MAC=aa:bb:cc:dd:ee:ff for STAGE >= 3}"
  IFS=: read -r a b c d e f <<< "$GIMBAL_MAC"
  EXTRA+=("-DMAC0=0x${a}" "-DMAC1=0x${b}" "-DMAC2=0x${c}" "-DMAC3=0x${d}" "-DMAC4=0x${e}" "-DMAC5=0x${f}")
fi

for var in BSA_MSGID_DEREGISTER BSA_MSGID_SEARCH BSA_MSGID_NOTIFREG BSA_MSGID_NOTIFDEREG BSA_MSGID_WRITE RUN_SECONDS; do
  if [ -n "${!var:-}" ]; then
    EXTRA+=("-D${var}=${!var}")
  fi
done

for flag in SEND_PING TEST_GENTLE_NUDGE TEST_SWEEP SKIP_DISC SKIP_SEARCH SEARCH_FFF0_FIRST C2_TOGGLE ACTIVE_TRACK_MENU PORTRAIT_RIGHT_UP; do
  if [ "${!flag:-0}" = "1" ]; then
    EXTRA+=("-D${flag}=1")
  fi
done

case "$TARGET" in
  probe)
    "$ZIG" cc --target=aarch64-linux-gnu.2.25 -shared -fPIC -nostdlib -ffreestanding -fno-builtin \
      -fno-stack-protector -Os -s -Wall -Wextra -Werror -Wno-unused-function \
      "${EXTRA[@]}" takeover_probe.c -o takeover_probe.so

    SIZE=$(wc -c < takeover_probe.so | tr -d ' ')
    if [ "$SIZE" -gt 65520 ]; then
      echo "ERROR: takeover_probe.so is $SIZE bytes (exceeds 65520-byte SET_FILE2 limit)" >&2
      exit 1
    fi
    echo "Built STAGE=${STAGE} -> takeover_probe.so ($SIZE bytes)"
    ;;
  af_inspect)
    "$ZIG" cc --target=aarch64-linux-gnu.2.25 -shared -fPIC -nostdlib -ffreestanding -fno-builtin \
      -fno-stack-protector -Os -s -Wall -Wno-unused-function af_inspect.c -o af_inspect.so

    SIZE=$(wc -c < af_inspect.so | tr -d ' ')
    if [ "$SIZE" -gt 65520 ]; then
      echo "ERROR: af_inspect.so is $SIZE bytes (exceeds 65520-byte SET_FILE2 limit)" >&2
      exit 1
    fi
    echo "Built af_inspect -> af_inspect.so ($SIZE bytes)"
    ;;
  *)
    echo "Usage: $0 [probe|af_inspect]" >&2
    exit 2
    ;;
esac
