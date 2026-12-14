#!/system/bin/sh
MODDIR=${0%/*}
. "$MODDIR/common.sh"

preflight_or_exit

if ! _lock_acquire "$NOMOUNT_DATA/.inject.flock" 120; then
    klogerr "failed to acquire injection lock"
    exit 1
fi
trap 'exit 1' INT TERM

"$MODDIR/bin/nm" module load --all
exit "$?"
