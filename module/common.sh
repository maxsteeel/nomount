#!/system/bin/sh
# Shared functions for NoMount's scripts

NOMOUNT_DATA="/data/adb/nomount"
LOADER="$MODDIR/bin/nm"
BOOT_SEMAPHORE="$NOMOUNT_DATA/.booting"
DISABLE_REASON="$NOMOUNT_DATA/.disable_reason"
DUMP_RULES_FLAG="$NOMOUNT_DATA/dump_rules"
PROP_FILE="$MODDIR/module.prop"
BASE_DESC="A kernel-level VFS path redirection metamodule for KernelSU and APatch."

klog()      { echo "<6>nomount: $*" > /dev/kmsg; }
klogwarn()  { echo "<4>nomount: $*" > /dev/kmsg; }
klogerr()   { echo "<3>nomount: $*" > /dev/kmsg; }

try() {
    local out
    out=$("$@" 2>&1) && return 0
    klogerr "$1 failed: $(echo "$out" | head -n 3 | tr '\n' ' ')"
    return 1
}

disable_module() {
    touch "$NOMOUNT_DATA/disable"
    if [ -n "$2" ]; then
        echo "$2" > "$DISABLE_REASON"
    else
        rm -f "$DISABLE_REASON"
    fi
    sed -i "s|^description=.*|description=[$1] \\\\n$BASE_DESC|" "$PROP_FILE"
    rm -f "$BOOT_SEMAPHORE"
}

load_ko() {
    local root_cmd=""
    if command -v ksud >/dev/null 2>&1 && ksud -h 2>&1 | grep -qE '(^|[[:space:]])insmod([[:space:]]|$)'; then root_cmd="ksud"
    elif command -v apd >/dev/null 2>&1 && apd -h 2>&1 | grep -qE '(^|[[:space:]])insmod([[:space:]]|$)'; then root_cmd="apd"; fi

    if [ -n "$root_cmd" ]; then
        if try "$root_cmd" insmod "$1" && "$LOADER" version >/dev/null 2>&1; then
            return 0
        fi
        klogwarn "$root_cmd path failed, falling back to lkmloader"
        rmmod nomount 2>/dev/null
    fi

    if ! { try "$MODDIR/lkm/lkmloader" "$1" && "$LOADER" version >/dev/null 2>&1; }; then
        klogerr "lkmloader failed; LKM not loaded"
        return 1
    fi
    return 0
}

_lock_acquire() {
    local n=0
    command exec 9>>"$1" || return 1
    until "$LOADER" --try-lock <&9; do
        if [ "$?" -ne 1 ] || [ "$((n += 1))" -ge "$2" ]; then
            _lock_release
            return 1
        fi
        sleep 1
    done
}

_lock_release() { exec 9>&-; }

BOOTLOOP_MAX=3

is_charging_boot() {
    local cmdline reason
    cmdline=$(cat /proc/cmdline 2>/dev/null)
    case " $cmdline " in
        *androidboot.mode=charger*|*androidboot.boot_reason=*charger*|*androidboot.bootreason=*charger*)
            return 0 ;;
    esac
    for reason in \
        "$(getprop ro.bootmode 2>/dev/null)" \
        "$(getprop ro.boot.mode 2>/dev/null)" \
        "$(getprop sys.boot.reason 2>/dev/null)"; do
        case "$reason" in
            *charger*) return 0 ;;
        esac
    done
    return 1
}

bootloop_check() {
    if ! _lock_acquire "$NOMOUNT_DATA/.boot.flock" 15; then
        klogerr "failed to acquire boot lock"
        return 1
    fi

    if [ -f "$NOMOUNT_DATA/disable" ]; then
        _lock_release
        return 1
    fi

    if is_charging_boot; then
        klog "charging boot detected, skipping bootloop marker"
        _lock_release
        return 0
    fi

    local current prev count
    current=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
    if [ -z "$current" ]; then
        current=$(grep '^btime ' /proc/stat 2>/dev/null | cut -d' ' -f2)
        current="fallback-${current:-unknown}"
    fi

    count=0
    if [ -f "$BOOT_SEMAPHORE" ] && [ -s "$BOOT_SEMAPHORE" ]; then
        prev=$(sed -n '1p' "$BOOT_SEMAPHORE" 2>/dev/null)
        [ -n "$prev" ] || prev="MISSING"
        count=$(sed -n '2p' "$BOOT_SEMAPHORE" 2>/dev/null)
        case "$count" in
            ''|*[!0-9]*) count=1 ;; # legacy marker: one unclean boot already happened
        esac
        if [ "$prev" != "$current" ]; then
            count=$((count + 1))
            if [ "$count" -ge "$BOOTLOOP_MAX" ]; then
                klogerr "Bootloop detected (prev=$prev current=$current count=$count/$BOOTLOOP_MAX)"
                disable_module "🚨 Bootloop Prevented" "bootloop"
                _lock_release
                return 1
            fi
            klogwarn "Unclean boot detected (prev=$prev current=$current count=$count/$BOOTLOOP_MAX), allowing boot"
            printf '%s\n%s\n' "$current" "$count" > "$BOOT_SEMAPHORE"
            _lock_release
            return 0
        fi
        # same boot id: keep marker as-is
    else
        klog "NoMount module boot log started"
        printf '%s\n%s\n' "$current" "0" > "$BOOT_SEMAPHORE"
    fi

    _lock_release
    return 0
}

ensure_lkm_loaded() {
    if ! _lock_acquire "$NOMOUNT_DATA/.lkm.flock" 60; then
        klogerr "failed to acquire LKM lock"
        return 1
    fi

    if "$LOADER" version >/dev/null 2>&1; then
        _lock_release
        return 0
    fi

    klog "Loading LKM..."
    if ! load_ko "$MODDIR/lkm/nomount.ko"; then
        klogerr "LKM load failed."
        _lock_release
        return 1
    fi
    klog "LKM loaded and initialized correctly."
    _lock_release
    return 0
}

preflight_or_exit() {
    [ -d "$NOMOUNT_DATA" ] || mkdir -p "$NOMOUNT_DATA"

    if [ -f "$NOMOUNT_DATA/disable" ]; then
        klog "SKIPPED initialization, Safe mode actived"
        exit 0
    fi

    bootloop_check || exit 1

    local prop_ver boot_id logged
    prop_ver=$(sed -n 's/^version=//p' "$PROP_FILE" 2>/dev/null | head -n 1)
    boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)
    logged=$(cat "$NOMOUNT_DATA/.version_logged" 2>/dev/null)
    if [ "$logged" != "$boot_id" ]; then
        klog "module version ${prop_ver:-unknown}"
        [ -n "$boot_id" ] && printf '%s\n' "$boot_id" > "$NOMOUNT_DATA/.version_logged"
    fi

    if ! ensure_lkm_loaded; then
        disable_module "❌ Kernel not patched or module failed to load" "lkm"
        exit 1
    fi
}

dump_all_rules_logcat() {
    log -t nomount -p i "rules dump started (triggered $*)"

    if ! "$LOADER" version >/dev/null 2>&1; then
        log -t nomount -p e "rules dump aborted: driver unavailable"
        return 1
    fi

    "$LOADER" rule list 2>/dev/null | {
        buf=""
        n=0
        while IFS= read -r line; do
            [ -n "$line" ] || continue
            if [ -n "$buf" ] && [ $(( ${#buf} + ${#line} + 3 )) -gt 900 ]; then
                log -t nomount -p i "$buf"
                buf="$line"
            else
                buf="${buf:+$buf ; }$line"
            fi
            n=$((n + 1))
        done
        [ -n "$buf" ] && log -t nomount -p i "$buf"
        log -t nomount -p i "rules dump end (total $n rules)"
    }
}
