#!/system/bin/sh
MODDIR=${0%/*}
. "$MODDIR/common.sh"

preflight_or_exit
klog "Kernel API ready (post-fs-data)"
exit 0
