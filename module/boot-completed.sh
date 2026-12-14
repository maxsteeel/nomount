#!/system/bin/sh
MODDIR=${0%/*}
. "$MODDIR/common.sh"

rm -f "$NOMOUNT_DATA/.boot.flock" \
      "$NOMOUNT_DATA/.lkm.flock" \
      "$NOMOUNT_DATA/.inject.flock"

if [ -f "$BOOT_SEMAPHORE" ]; then
    sed -i "s|^description=.*|description=$BASE_DESC|" "$PROP_FILE"
    rm -f "$BOOT_SEMAPHORE" "$DISABLE_REASON"
fi

klog "boot completed safely."

if [ -f "$DUMP_RULES_FLAG" ]; then
    dump_all_rules_logcat "on boot" || true
fi

exit 0
