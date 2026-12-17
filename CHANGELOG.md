## NoMount v2.4.0 is here! 🎉

This release is a big one across the whole stack: kernel, userspace, module scripts, and WebUI!

The wire protocol remains compatible (v24), including backward compatibility for older 4 KB payload callers, but this release includes important kernel fixes and loader/script changes, so updating the module and driver together is recommended.

### Small Changelog:
> There are a lot of changes in this version, so this is a summary of the most important ones.

- kernel/:
  - **Direct backing fast path for read-only files.** Read-only regular files can bypass the proxy backing file open when safe, with expanded native-file support (including read-only ext4/f2fs, tmpfs/ramfs/verity cases) and direct reads for encrypted backings once the key is available. `fsync` and splice-read are served through the shared mapping, `llseek` is delegated to the VFS/generic helpers, and common ioctls can be served without opening the backing file.
  - **Lookup/revalidate/readdir performance pass.** Reduced hot-path overhead in lookup, revalidate, getattr, open/read/write iterators, and directory iteration: cached backing inode/superblock checks, fewer UID/RCU checks when UID filtering is idle, smaller child-array hashing fast path, cheaper virtual child emission, and skipping the readdir proxy when no child needs filtering.
  - **VFS correctness and lifecycle fixes.** Unified `nm_dir_node`/`nm_leaf` into `nm_node`, proxied backing directory lookups, resolved virtual backing paths, rejected rename targets before rebind, rebound replaced backing rules, pinned native parents with full paths, validated backing children from pinned dentries, preserved symlink backings, and invalidated stale cached dentries when rules change.
  - **Stability fixes.** Drained pending node RCU callbacks before unload (fixing rmmod panics on deep trees), skipped dentry invalidation/topology probes under pure virtual parents, avoided aborting rule adds when a parent path cannot be resolved, and others misc fixes.
  - **Security/compat hardening.** Non-capable UIDs now get `-ENODEV` from key preparse, sysfs nodes are removed at load and restored on unload, salt hash is randomized at boot (`get_random_bytes()` fallback), and statx/backport compatibility was fixed for older kernels (including pre-4.11).

- userspace/:
  - **Multipage key payload batching.** `nm` and the kernel now support multipage rule payloads (up to 1 MB for list/startup and 64 KB batched add/del), cutting round trips for large rule sets while keeping compatibility with older 4 KB payload callers.
  - **Faster module scanning/loading.** Module load/unload got multiple fast paths: skip redundant partition symlink walks, reuse dir streams for opaque checks, fold overlay-marker detection into the walk, skip tree walks when rules map directly, retry dangling intra-module symlinks, and faster rule payload packing.
  - **New module/rule CLI conveniences.** Added `nm module load/unload --all` (with `--only`/`--targets`) and `nm rule list --mod=<id|path>` (including JSON output) to filter/list rules by module.

- module/:
  - **Bootloop protector false-positive fix.** Unclean boots (power off mid-boot) and charging-only boots no longer trigger safe mode on the first offense. Charging boots are ignored for marker accounting, and the protector now allows a few unclean boots before disabling injection (while still catching real bootloops).
  - **Android 17 (6.18) KMI selection.** Installer/LKM selection now distinguishes `android17-6.18` `kg5` vs `kg6` builds (using `ksud boot-info current-kmi` when available, with safe fallbacks/guards) to avoid loading the wrong LKM.
  - **Script improving/cleanup.** Deduped preflight checks, tracked disable reasons (`manual|bootloop|lkm`), improved boot/LKM lock handling and fallback logging, and removed the disable flag when flashing a new module version.

- webui/:
  - **M3E UI polish pass.** Refined navigation, switches, buttons, dialogs, FAB, menus/selects, chips, and the app selector sheet with smoother Material 3 Expressive motion (including drag-to-dismiss for the app sheet and cleaner state transitions).
  - **Pull-to-refresh indicator.** Added a real M3E shape-morph pull-to-refresh indicator with progress scrub/continue behavior and a minimum visible time so quick refreshes are still visible.
  - **Faster and more reliable behavior.** Avoided redundant tab loads, deferred app scanning until needed, preferred `ksu.pm()` for UID/app scanning with fallbacks, kept tab/list state consistent, and others misc improvements
  - **Driver-unavailable UX fix.** Driver-dependent UI (modules/exclusions/driver actions) is hidden before first paint when the driver is unavailable, preventing flicker and confusing controls.
  - **External modules in module list.** Modules that inject rules externally (for example, via `nm` in `service.sh`) now appear in the WebUI with an `External` chip and in-session hot unload/load support (no persistent snapshot).

- ci/docs:
  - Release workflow now handles flat artifact layouts for immutable release publishing.
  - README updated with refreshed screenshots, module CLI docs, and the Crowdin translation link.

and a lot of other misc fixes and cleanups :)

#### Thanks to everyone who tested, reported, and helped shape this release: @sohan-f, @ZQZCC, @nleloc and the testers in the Telegram group 🫂

**Full Changelog**: https://github.com/maxsteeel/nomount/compare/v2.3.1...v2.4.0
