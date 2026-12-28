## NoMount v2.4.1 is here! 🎉

This is a bugfix/performance release focused on kernel readdir and VFS correctness.
Wire protocol remains v24, but I highly recommend updating both the kernel and the module.

### Small Changelog:

- kernel/:
  - **Readdir cursor rework:**
    - Replaced the high-bit virtual offset protocol with a lazily allocated per-file cursor and small sequential cookies (`1..N`), removing the sig/frag offset encoding.
  - **Immutable mount stat fidelity:**
    - For immutable superblocks, virtual inode stat now uses `generic_fillattr()` on the virtual inode and reports `STATX_ATTR_IMMUTABLE` with the immutable/compressed attributes mask instead of delegating to backing inode getattr.
    - Now immutable virtual inode timestamps are seeded from the mount root inode, and `nm_sync_inode_times()` ignores NULL sources.
  - **Readdir performance/correctness pass:** 
    - Bloom-skip child lookup misses under hijacked directories (#154, @sohan-f).
    - Dedupe virtual emits for probed stock entries and chain virtual emit into the final stock getdents call (#151, @sohan-f).
    - Skip the readdir proxy for whiteouts on absent stock entries.
    - Snapshot proxy targets so multi-target proxy dirs avoid per-entry RCU rule lookups.
    - Trim redundant dentry revalidate checks.
  - **VFS correctness fixes:**
    - Keep virtual file size/seek reporting fresh (#147, @sohan-f).
    - Copy SELinux context directly from the backing inode.
    - Propagate lookup errors during rule materialization instead of masking non-`-ENOENT` failures as negative dentries.
    - Keep overlay-backed files on the proxied backing open (#146, @sohan-f).
    - Exclude tmpfs from the direct-read path (#148, @sohan-f).
    - Fix UID gating key/encoding and readdir lifetime (#153, @sohan-f).
  - **Compat/misc:**
    - Detect `->iterate` for iterate_shared-only kernels.
    - Add `file_write_and_wait_range` compat for kernels < 4.13. Log NoMount version at boot (#150).

- webui/:
  - Added an "Use expressive palette" toggle (default on) with a more neutral palette option, persisted with theme config.
  - Missing translations now fall back to English (and keep original hardcoded text when a key is missing in both).
  - Synchronize Crowdin translations, added French and Ukrainian languages.
  - Dropped the broken lightness slider from the custom color picker.

#### Thanks to @sohan-f for the fixes, and to every person who reported bugs and testing every change 🫂

**Full Changelog**: https://github.com/maxsteeel/nomount/compare/v2.4.0...v2.4.1