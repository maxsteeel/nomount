ui_print " "
ui_print "======================================="
ui_print "               NoMount                 "
ui_print "  Native Kernel Injection Metamodule   "
ui_print "======================================="
ui_print " "

ui_print "- Device Architecture: $ARCH"

# KernelSU reports x86_64 devices as "x64", Magisk as "x86_64"
ARCH_BIN="$ARCH"
[ "$ARCH_BIN" = "x64" ] && ARCH_BIN="x86_64"

# Check root implementation
if [ "$KSU" = "true" ] || command -v ksud >/dev/null 2>&1 || [ -x /data/adb/ksu/bin/ksud ]; then
  ROOT_IMP=ksu
  ui_print "- Root implementation: KernelSU"
elif [ "$APATCH" = "true" ] || command -v apd >/dev/null 2>&1 || [ -x /data/adb/ap/bin/apd ]; then
  ROOT_IMP=ap
  ui_print "- Root implementation: APatch"
else
  abort "! Unsupported root env"
fi

if [ ! -f "$MODPATH/bin/nm-$ARCH_BIN" ]; then
  abort "! Unsupported architecture: $ARCH"
fi
mv "$MODPATH/bin/nm-$ARCH_BIN" "$MODPATH/bin/nm"
set_perm "$MODPATH/bin/nm" 0 0 0755

mv "$MODPATH/bin/lkmloader-$ARCH_BIN" "$MODPATH/lkm/lkmloader"
set_perm "$MODPATH/lkm/lkmloader" 0 0 0755
rm -rf "$MODPATH"/bin/nm-* "$MODPATH"/bin/lkmloader-*

try_load_ko() {
  local output
  local root_cmd=""

  if command -v ksud >/dev/null 2>&1 && ksud -h 2>&1 | grep -qE '(^|[[:space:]])insmod([[:space:]]|$)'; then
    root_cmd="ksud"
  elif command -v apd >/dev/null 2>&1 && apd -h 2>&1 | grep -qE '(^|[[:space:]])insmod([[:space:]]|$)'; then
    root_cmd="apd"
  fi

  if [ -n "$root_cmd" ]; then
    if output=$("$root_cmd" insmod "$1" 2>&1) && "$MODPATH/bin/nm" version >/dev/null 2>&1; then
      return 0
    fi
    if echo "$output" | grep -qi "File exists"; then
      return 0
    fi
    ui_print "  [!] $root_cmd insmod failed: $output"
  fi

  if output=$("$MODPATH/lkm/lkmloader" "$1" 2>&1) && "$MODPATH/bin/nm" version >/dev/null 2>&1; then
    return 0
  fi

  if echo "$output" | grep -qi "File exists"; then
    return 0
  fi

  ui_print "  [!] lkmloader failed: $output"
  return 1
}

detect_android17_6_18_kmi() {
  # 1. KernelSU: ksud boot-info current-kmi
  local kmi=""
  if command -v ksud >/dev/null 2>&1; then
    kmi=$(ksud boot-info current-kmi 2>/dev/null || true)
  elif [ -x /data/adb/ksu/bin/ksud ]; then
    kmi=$(/data/adb/ksu/bin/ksud boot-info current-kmi 2>/dev/null || true)
  fi
  case "$kmi" in
    *-kg5*) echo 5; return 0 ;;
    *-kg6*) echo 6; return 0 ;;
  esac

  # 2. Parse generation from uname -r (e.g. 6.18.32-android17-5-g...)
  local uname_r gen patch_ver
  uname_r=$(uname -r)
  gen=$(echo "$uname_r" | grep -oE 'android17-[0-9]+' | head -1 | grep -oE '[0-9]+$')
  case "$gen" in
    5) echo 5; return 0 ;;
    0|1|2|3|4) echo 5; return 0 ;;
    6) echo 6; return 0 ;;
    '' ) ;;
    *) echo 6; return 0 ;; # unknown future gen => newest
  esac

  # 3. Version heuristic
  patch_ver=$(echo "$uname_r" | sed -n 's/^6\.18\.\([0-9][0-9]*\).*/\1/p')
  if [ -n "$patch_ver" ]; then
    if [ "$patch_ver" -le 32 ] 2>/dev/null; then
      echo 5; return 0
    fi
    if [ "$patch_ver" -ge 65 ] 2>/dev/null; then
      echo 6; return 0
    fi
  fi

  echo ""
  return 1
}

load_ko_for_kernel() {
  local kver="$1" akver="$2" arch_sfx="$3" kmi_suffix="$4"
  local exact="$MODPATH/lkm/nomount-${akver}-${kver}${kmi_suffix}${arch_sfx}.ko"
  local mod
  local found=0

  if [ -n "$akver" ] && [ -f "$exact" ]; then
    found=1
    ui_print "  [*] Trying: ${exact##*/}"
    if try_load_ko "$exact"; then
      mv "$exact" "$MODPATH/lkm/nomount.ko"
      return 0
    fi
  fi

  for mod in "$MODPATH"/lkm/nomount*-${kver}${kmi_suffix}${arch_sfx}.ko; do
    [ -f "$mod" ] || continue
    [ "$mod" = "$exact" ] && continue
    found=1
    ui_print "  [*] Trying fallback: ${mod##*/}"
    if try_load_ko "$mod"; then
      mv "$mod" "$MODPATH/lkm/nomount.ko"
      return 0
    fi
  done

  [ "$found" = 0 ] && return 2
  return 1
}

OLD_MODPATH="/data/adb/modules/nomount"
KVER=$(uname -r | cut -d'.' -f1,2)
AKVER=$(uname -r | grep -oE 'android[0-9]+')
ARCH_SFX=""
[ "$ARCH_BIN" = "x86_64" ] && ARCH_SFX="-x86_64"
KMI_SUFFIX=""

if [ "$KVER" = "6.18" ] && [ "$AKVER" = "android17" ]; then
  KMI_GEN=$(detect_android17_6_18_kmi) || KMI_GEN=""
  if [ -n "$KMI_GEN" ]; then
    KMI_SUFFIX="-kg${KMI_GEN}"
  else
    ui_print " "
    ui_print "***************************************************"
    ui_print "* [!] android17-6.18 KMI generation unknown        *"
    ui_print "***************************************************"
    ui_print "* Could not determine KMI generation (kg5/kg6).    *"
    ui_print "* Refusing to load a potentially incompatible LKM  *"
    ui_print "* to avoid bootloop.                               *"
    ui_print "***************************************************"
    ui_print " "
    abort "! Unknown android17-6.18 KMI generation"
  fi
fi

if [ -n "$AKVER" ]; then
  if [ -n "$KMI_SUFFIX" ]; then
    ui_print "- Detected Kernel: $KVER ($AKVER$KMI_SUFFIX branch)"
  else
    ui_print "- Detected Kernel: $KVER ($AKVER branch)"
  fi
else
  ui_print "- Detected Kernel: $KVER (Custom/Unknown branch)"
fi

API_RESPONDS=false
LKM_RUNNING=false
BUILTIN=false
STAGED_FOR_REBOOT=false
LOADED_FRESH=false

ui_print "- Checking kernel support via internal API..."
if "$MODPATH/bin/nm" version >/dev/null 2>&1; then
  API_RESPONDS=true
elif [ -x "$OLD_MODPATH/bin/nm" ] && "$OLD_MODPATH/bin/nm" version >/dev/null 2>&1; then
  API_RESPONDS=true
fi

if [ "$API_RESPONDS" = true ]; then
  if grep -q '^nomount ' /proc/modules; then
    LKM_RUNNING=true
  else
    BUILTIN=true
  fi
fi

if [ "$BUILTIN" = true ]; then
  ui_print "  [OK] NoMount is built into the kernel."
  rm -rf "$MODPATH/lkm"

elif [ "$LKM_RUNNING" = true ]; then
  ui_print "  [*] Active LKM detected."
  ui_print "  [*] Verifying new driver (no unload)..."

  load_ko_for_kernel "$KVER" "$AKVER" "$ARCH_SFX" "$KMI_SUFFIX"
  KO_RC=$?

  if [ "$KO_RC" = 0 ]; then
    STAGED_FOR_REBOOT=true
    ui_print "  [+] New driver verified and staged for the next reboot."
  elif [ "$KO_RC" = 2 ]; then
    ui_print "  [*] No new KO shipped; keeping the running driver as is."
  else
    ui_print "  [!] New driver failed verification; keeping the running one."
    if [ -f "$OLD_MODPATH/lkm/nomount.ko" ]; then
      mkdir -p "$MODPATH/lkm"
      cp "$OLD_MODPATH/lkm/nomount.ko" "$MODPATH/lkm/nomount.ko"
      cp "$OLD_MODPATH/bin/nm" "$MODPATH/bin/nm" 2>/dev/null && set_perm "$MODPATH/bin/nm" 0 0 0755
    fi
  fi

  rm -f "$MODPATH"/lkm/nomount-*.ko

else
  ui_print "  [*] Built-in support not found. Attempting LKM injection..."

  if load_ko_for_kernel "$KVER" "$AKVER" "$ARCH_SFX" "$KMI_SUFFIX"; then
    LOADED_FRESH=true
  fi

  if [ "$LOADED_FRESH" = false ] && [ -f "$OLD_MODPATH/lkm/nomount.ko" ]; then
    ui_print "  [!] New driver failed; restoring previous working LKM..."
    mkdir -p "$MODPATH/lkm"
    cp "$OLD_MODPATH/lkm/nomount.ko" "$MODPATH/lkm/nomount.ko"
    cp "$OLD_MODPATH/bin/nm" "$MODPATH/bin/nm" 2>/dev/null && set_perm "$MODPATH/bin/nm" 0 0 0755
    if try_load_ko "$MODPATH/lkm/nomount.ko"; then
      LOADED_FRESH=true
    fi
  fi

  rm -f "$MODPATH"/lkm/nomount-*.ko

  if [ "$LOADED_FRESH" = false ]; then
    ui_print " "
    ui_print "***************************************************"
    ui_print "* [!] WARNING: KERNEL DRIVER NOT DETECTED         *"
    ui_print "***************************************************"
    ui_print "* NoMount Internal API missing/unresponsive and   *"
    ui_print "* no compatible loadable kernel module was found. *"
    ui_print "*                                                 *"
    ui_print "* This module will NOT FUNCTION until you flash   *"
    ui_print "* a Kernel compiled with CONFIG_NOMOUNT=y         *"
    ui_print "***************************************************"
    ui_print " "
    abort "! Kernel module not detected"
  fi
fi

NM_REQUIRED_VER=22
NM_CURRENT_VER=$("$MODPATH/bin/nm" version 2>/dev/null | head -1 | grep -oE '^[0-9]+' | head -1)
NM_CURRENT_VER=${NM_CURRENT_VER:-0}

if [ "$NM_CURRENT_VER" -lt "$NM_REQUIRED_VER" ]; then
  if [ "$BUILTIN" = true ]; then
    ui_print " "
    ui_print "***************************************************"
    ui_print "* [!] BUILT-IN DRIVER TOO OLD                     *"
    ui_print "***************************************************"
    ui_print "* Built-in driver: v${NM_CURRENT_VER}             *"
    ui_print "* Required:        v${NM_REQUIRED_VER}            *"
    ui_print "*                                                 *"
    ui_print "* This kernel has an older NoMount built into it. *"
    ui_print "* Flash a kernel with v${NM_REQUIRED_VER}+, or    *"
    ui_print "* downgrade to NoMount v2.1.x.                    *"
    ui_print "***************************************************"
    ui_print " "
    abort "! Built-in driver v${NM_CURRENT_VER} incompatible (v${NM_REQUIRED_VER} required)"
  elif [ "$STAGED_FOR_REBOOT" = true ]; then
    ui_print "  [!] Current driver: v${NM_CURRENT_VER}; this module requires v${NM_REQUIRED_VER}+"
    ui_print "  [!] A v${NM_REQUIRED_VER} driver is staged for the next boot."
    ui_print "  [!] Do NOT use 'nm rule' or 'nm uid' until you reboot:"
    ui_print "      the v${NM_REQUIRED_VER} CLI cannot talk to the v${NM_CURRENT_VER} driver."
  else
    ui_print " "
    ui_print "***************************************************"
    ui_print "* [!] KERNEL DRIVER TOO OLD                       *"
    ui_print "***************************************************"
    ui_print "* Current driver: v${NM_CURRENT_VER}              *"
    ui_print "* Required:       v${NM_REQUIRED_VER} as minimum  *"
    ui_print "*                                                 *"
    ui_print "* No compatible driver update is available for    *"
    ui_print "* this kernel. Update your kernel first, then     *"
    ui_print "* reinstall this module. If you cannot update    *"
    ui_print "* the kernel, downgrade to NoMount v2.1.x.        *"
    ui_print "***************************************************"
    ui_print " "
    abort "! Kernel driver v${NM_CURRENT_VER} incompatible (v${NM_REQUIRED_VER} required)"
  fi
fi

if [ "$STAGED_FOR_REBOOT" = true ]; then
  ui_print "  [OK] Update staged. Reboot to activate the new driver."
  if [ "$NM_CURRENT_VER" -ge "$NM_REQUIRED_VER" ]; then
    ui_print "       The current driver keeps working until then."
  fi
else
  ui_print "  [OK] System is ready for injection."
fi

NOMOUNT_DATA="/data/adb/nomount"
mkdir -p "$NOMOUNT_DATA"
rm -f "$NOMOUNT_DATA/.booting" "$NOMOUNT_DATA/disable" "$NOMOUNT_DATA/.disable_reason"

mkdir -p "/data/adb/$ROOT_IMP/bin"
if ln -sf "/data/adb/modules/nomount/bin/nm" "/data/adb/$ROOT_IMP/bin/nm"; then
  ui_print "- Symlink created."
else
  ui_print "! Failed to create 'nm' symlink, skipping.."
fi

ui_print "- Installation complete."
