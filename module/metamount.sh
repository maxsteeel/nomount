#!/system/bin/sh
MODDIR=${0%/*}
. "$MODDIR/common.sh"

MODULES_DIR="/data/adb/modules"

[ -d "$NOMOUNT_DATA" ] || mkdir -p "$NOMOUNT_DATA"

if [ -f "$NOMOUNT_DATA/disable" ]; then
    exit 0
fi

if ! bootloop_check; then
    exit 1
fi

if ! ensure_lkm_loaded; then
    disable_module "❌ Kernel not patched or module failed to load"
    exit 1
fi

if ! _lock_acquire "$NOMOUNT_DATA/.inject.flock" 120; then
    klogerr "failed to acquire injection lock"
    exit 1
fi
trap 'exit 1' INT TERM

set -o pipefail
"$MODDIR/bin/nm" module load --all
status=$?

if [ "$status" -eq 0 ]; then
    sed -i "s|^description=.*|description=$BASE_DESC|" "$PROP_FILE"
fi

exit "$status"
