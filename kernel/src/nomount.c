#include <linux/init.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/namei.h>
#include <linux/cred.h>
#include <linux/xattr.h>
#include <linux/module.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <asm/ioctls.h>
#include <linux/security.h>
#include <linux/posix_acl.h>
#include "nomount.h"

/*** Helpers ***/

/** UID gating **/
static bool nm_block_isolated_uids = false;
static struct static_key_false nm_uid_check_key;

static __always_inline bool nm_uid_check_live(void)
{
    return static_branch_unlikely(&nm_uid_check_key);
}

static inline void nm_uid_check_arm(void)
{
    if (!nm_uid_check_live()) static_branch_enable(&nm_uid_check_key);
}

static inline bool nm_uid_gate_needed(void)
{
    return READ_ONCE(nm_block_isolated_uids) || rcu_access_pointer(nm_uids);
}

static inline void nm_uid_check_disarm(void)
{
    if (nm_uid_check_live() && !nm_uid_gate_needed()) static_branch_disable(&nm_uid_check_key);
}

static __always_inline bool nm_is_isolated_uid_blocked(uid_t target_uid)
{
    if (unlikely(READ_ONCE(nm_block_isolated_uids))) {
        uid_t app_id = target_uid % 100000U;
        return app_id >= 90000U && app_id <= 99999U;
    }
    return false;
}

static __always_inline bool nm_check_uid_blocked_rcu(uid_t target_uid)
{
    struct nm_uid_array *arr;

    if (nm_is_isolated_uid_blocked(target_uid)) return true;

    if (!(arr = rcu_dereference(nm_uids))) return false;
    if (nm_uid_bloom_test(arr, target_uid)) {
        for (int i = 0; i < arr->count; i++) {
            if (arr->uids[i] == target_uid)
                return true;
        }
    }
    return false;
}

static __always_inline bool nm_is_uid_blocked_rcu(uid_t target_uid)
{
    return nm_uid_check_live() && nm_check_uid_blocked_rcu(target_uid);
}

static __always_inline bool nm_is_uid_blocked(uid_t target_uid)
{
    bool blocked;

    if (likely(!nm_uid_check_live())) return false;

    rcu_guard();
    blocked = nm_is_uid_blocked_rcu(target_uid);
    return blocked;
}

/** Node and rule lookup **/
static __always_inline bool nm_child_matches(struct nm_node *node, const char *name, size_t len)
{
    if (unlikely(node->name_len != len)) return false;
    const char *child_name = nm_node_name(node);
    return child_name[0] == name[0] && child_name[len - 1] == name[len - 1] && !memcmp(child_name, name, len);
}

static bool nm_rules_overlap(const struct nm_rule *a, const struct nm_rule *b)
{
    unsigned int lo = max(a->target_uid, b->target_uid), hi = min(a->uid_end, b->uid_end);
    if (lo > hi) return false;
    if (a->deny_start > b->deny_start) swap(a, b);
    if (a->deny_start && a->deny_start <= lo && lo <= a->deny_end) {
        if (a->deny_end >= hi) return false;
        lo = a->deny_end + 1;
    }
    return !(b->deny_start && b->deny_start <= lo && b->deny_end >= hi);
}

static struct nm_rule *nm_select_rule_from_array(struct nm_rule_array *arr, unsigned int uid)
{
    struct nm_rule *fallback = NULL;
    if (!arr) return NULL;
    if (!arr->uid_count) return arr->rules;

    struct nm_rule *r = arr->rules, *end = r + arr->count;
    if (arr->uid_count != arr->count) fallback = r++;
    while (r < end) {
        if (r->target_uid > uid) break;
        if (uid <= r->uid_end) {
            if (r->deny_start && uid >= r->deny_start && uid <= r->deny_end) { r++; continue; }
            return r;
        }
        r++;
    }
    return fallback;
}

static inline struct nm_rule *nm_select_rule(struct nm_node *node, unsigned int uid)
{
    return nm_select_rule_from_array(rcu_dereference_check(node->rules, lockdep_is_held(&nm_mutex)), uid);
}

static struct nm_node *nm_find_child_h(struct nm_child_array *children, const char *name, size_t len, u32 hash)
{
    struct nm_child *entries = nm_entries(children);
    u32 bucket, i;

    if (!children->bucket_slots) {
        for (i = 0; i < children->count; i++)
            if (nm_child_matches(entries[i].node, name, len))
                return entries[i].node;
        return NULL;
    }
    bucket = nm_child_bucket(children, hash);
    for (i = children->starts[bucket]; i < children->starts[bucket + 1]; i++)
        if (entries[i].hash == hash && nm_child_matches(entries[i].node, name, len))
            return entries[i].node;
    return NULL;
}

static struct nm_node *nm_find_child(struct nm_node *parent, const char *name, size_t len)
{
    struct nm_child_array *arr;

    if (!parent || !(arr = rcu_dereference_check(parent->children, lockdep_is_held(&nm_mutex))))
        return NULL;
    return nm_find_child_h(arr, name, len, arr->bucket_slots ? nm_name_hash(name, len) : 0);
}

static struct nm_node *nm_child_lookup(struct nm_node *parent, const char *name, size_t len)
{
    struct nm_child_array *arr;
    u32 hash = 0;

    if (!parent)
        return NULL;
    arr = rcu_dereference(parent->children);
    if (!arr || (arr->bucket_slots && !nm_child_bloom_maybe(arr, name, len, &hash)))
        return NULL;
    return nm_find_child_h(arr, name, len, hash);
}

static bool nm_resolve_rule_from_node(struct nm_node *node, struct nm_rule_info *out, bool *uid_blocked)
{
    struct nm_rule_array *arr = rcu_dereference(node->rules);
    struct nm_rule *rule;
    uid_t fsuid = 0;

    if (unlikely(nm_uid_check_live())) {
        fsuid = current_fsuid().val;
        if (nm_check_uid_blocked_rcu(fsuid)) {
            if (uid_blocked) *uid_blocked = true;
            return false;
        }
    } else if (arr && arr->uid_count) {
        fsuid = current_fsuid().val;
    }
    rule = nm_select_rule_from_array(arr, fsuid);
    if (!rule) return false;

    out->flags = rule->flags;
    out->backing_child = false;
    out->v_ino = node->v_ino;
    out->r_path = rule->r_path;
    out->key = (unsigned long)node;
    out->node = (rule->flags & NM_FLAG_WHITEOUT) ? NULL : node;
    if (out->node) atomic_inc(&out->node->refs);
    if (out->r_path.dentry) path_get(&out->r_path);
    return true;
}

static void nm_init_inode_secctx(struct inode *inode, struct inode *r_inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
	struct lsm_context cp = { };
	if (security_inode_getsecctx(r_inode, &cp) || !cp.context) return;
	(void)security_inode_notifysecctx(inode, cp.context, cp.len);
	security_release_secctx(&cp);
#else
	void *ctx = NULL;
	u32 ctxlen = 0;
	if (security_inode_getsecctx(r_inode, &ctx, &ctxlen) || !ctx) return;
	(void)security_inode_notifysecctx(inode, ctx, ctxlen);
	security_release_secctx(ctx, ctxlen);
#endif
}

/** Inode initialization **/
#ifdef CONFIG_LOCKDEP
static struct lock_class_key nm_virtual_dir_lock_key;
#endif

static void nm_init_prealloc_inode(struct inode *inode, struct nm_inode_info *info, unsigned long v_ino)
{
    struct inode *r_inode = info->r_path.dentry ? d_backing_inode(info->r_path.dentry) : NULL;

    if (r_inode) {
        inode->i_mode = nm_visible_mode(r_inode->i_mode);
        inode->i_size = i_size_read(r_inode);
        inode->i_blocks = r_inode->i_blocks;
        inode->i_uid = r_inode->i_uid;
        inode->i_gid = r_inode->i_gid;
#ifdef CONFIG_FS_POSIX_ACL
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
        inode->i_acl = inode->i_default_acl = ACL_DONT_CACHE;
#endif
#endif
        inode->i_rdev = r_inode->i_rdev;
        if (S_ISLNK(r_inode->i_mode)) inode->i_link = r_inode->i_link;
        set_nlink(inode, S_ISDIR(r_inode->i_mode) ? 2 : 1);
        inode->i_mapping = r_inode->i_mapping;
        inode->i_generation = r_inode->i_generation;
        inode->i_op = (!S_ISDIR(r_inode->i_mode)) ? &nm_file_iops : &nm_dir_iops;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
        inode->i_fop = S_ISDIR(r_inode->i_mode) ? &nm_dir_fops : ((r_inode->i_fop && r_inode->i_fop->mmap_prepare) ? &nm_file_fops_mmap_prepare : &nm_file_fops);
#else
        inode->i_fop = S_ISDIR(r_inode->i_mode) ? &nm_dir_fops : &nm_file_fops;
#endif
        inode->i_flags |= (r_inode->i_flags & (S_IMMUTABLE | S_SYNC | S_DIRSYNC | S_APPEND | S_VERITY));
        info->direct_ok = S_ISREG(inode->i_mode) &&
                          inode->i_sb->s_magic != OVERLAYFS_SUPER_MAGIC &&
                          nm_is_direct_fs_supported(r_inode->i_sb);
        nm_init_inode_secctx(inode, r_inode);
    } else {
        info->direct_ok = false;
        inode->i_mode = (S_IFDIR | 0755);
        inode->i_size = 4096;
        inode->i_blocks = 8;
        inode->i_uid = GLOBAL_ROOT_UID;
        inode->i_gid = GLOBAL_ROOT_GID;
        set_nlink(inode, 2);
        inode->i_op = &nm_dir_iops;
        inode->i_fop = &nm_dir_fops;
        inode->i_flags |= S_PRIVATE;
    }

    if (nm_is_immutable_fs(inode->i_sb) && inode->i_sb->s_root)
        nm_sync_inode_times(inode, d_backing_inode(inode->i_sb->s_root));
    else
        nm_sync_inode_times(inode, r_inode);

    info->r_inode = r_inode;
    inode->i_ino = v_ino;
    inode->i_private = info;
    inode->i_flags |= S_NOATIME | S_NOCMTIME;
    if (!S_ISLNK(inode->i_mode)) inode->i_opflags |= IOP_NOFOLLOW;
}

/** Backing name validation **/
static __always_inline bool nm_backing_name_matches(struct dentry *dentry, struct dentry *parent,
                                                   const struct qstr *name, unsigned int *dflags,
                                                   unsigned int *hash, bool rcu_walk)
{
    const char *wanted;
    unsigned int len, seq;
    bool valid;

    if (!rcu_walk) rcu_read_lock();
    wanted = READ_ONCE(name->name);
    len = READ_ONCE(name->len);
    seq = raw_seqcount_begin(&dentry->d_seq);
    valid = READ_ONCE(dentry->d_parent) == parent && !d_unlinked(dentry) &&
            READ_ONCE(dentry->d_name.len) == len && !memcmp(READ_ONCE(dentry->d_name.name), wanted, len);
    *dflags = READ_ONCE(dentry->d_flags);
    if (hash && unlikely(*dflags & DCACHE_OP_REVALIDATE)) *hash = READ_ONCE(dentry->d_name.hash);
    if (read_seqcount_retry(&dentry->d_seq, seq)) valid = false;
    if (!rcu_walk) rcu_read_unlock();
    return valid;
}

/** Inode attribute helpers **/
static bool nm_inode_matches_attrs(struct inode *inode, struct inode *r_inode)
{
    return !r_inode || nm_inode_is_new(inode) || (inode->i_mode == nm_visible_mode(r_inode->i_mode) && uid_eq(inode->i_uid, r_inode->i_uid) && gid_eq(inode->i_gid, r_inode->i_gid));
}

static bool nm_inode_matches_binding(struct inode *inode, const struct path *path, const void *node, bool opaque)
{
    struct nm_inode_info *info = READ_ONCE(inode->i_private);

    if (!info || info->node != node || !path_equal(&info->r_path, path) || (node && info->opaque != opaque))
        return false;
    return nm_inode_matches_attrs(inode, info->r_inode);
}

static bool nm_binding_matches_rule(struct inode *inode, struct nm_inode_info *info, const struct nm_rule *rule)
{
    struct dentry *d, *rd;
    struct inode *r_inode;

    if (unlikely(!info || info->backing_child || info->opaque))
        return false;
    if (unlikely(!(r_inode = READ_ONCE(info->r_inode)) || !r_inode->i_nlink || !(d = READ_ONCE(info->r_path.dentry))))
        return false;
    if (likely(d == READ_ONCE(rule->r_path.dentry)))
        return nm_inode_matches_attrs(inode, r_inode);
    if (unlikely(!(rd = READ_ONCE(rule->r_path.dentry)) || d->d_parent != rd->d_parent ||
              d->d_name.len != rd->d_name.len || memcmp(d->d_name.name, rd->d_name.name, rd->d_name.len)))
        return false;
    return nm_inode_matches_attrs(inode, r_inode);
}

static bool nm_dir_binding_matches_rule(struct inode *inode, struct nm_inode_info *info,
                                        const struct nm_rule *rule, const struct nm_node *node)
{
    struct dentry *d, *rd;
    bool match = false;

    if (!info || info->node != node || info->opaque != !!(rule->flags & NM_FLAG_OPAQUE) ||
        (info->r_inode && !READ_ONCE(info->r_inode->i_nlink))) return false;
    if (!path_equal(&info->r_path, &rule->r_path)) {
        d = info->r_path.dentry;
        rd = rule->r_path.dentry;
        if (!d || !rd || info->r_path.mnt != rule->r_path.mnt || d_mountpoint(d) ||
            (READ_ONCE(d->d_flags) & DCACHE_OP_REVALIDATE)) return false;
        spin_lock(&rd->d_lock);
        /* Don't wait on a second d_lock: rename may take them in reverse order. */
        if ((!d_inode(rd) || !READ_ONCE(d_inode(rd)->i_nlink)) && spin_trylock(&d->d_lock)) {
            match = !d_unhashed(d) && d->d_parent == rd->d_parent &&
                    d->d_name.len == rd->d_name.len && !memcmp(d->d_name.name, rd->d_name.name, rd->d_name.len);
            spin_unlock(&d->d_lock);
        }
        spin_unlock(&rd->d_lock);
        if (!match) return false;
    }
    return nm_inode_matches_attrs(inode, info->r_inode);
}

/** RCU node/inode lifecycle **/
static atomic_t nm_node_rcu_pending = ATOMIC_INIT(0);

static void nm_node_rcu_free(struct rcu_head *head)
{
    struct nm_node *node = container_of(head, struct nm_node, rcu);
    kfree(rcu_dereference_raw(node->children));
    kfree(rcu_dereference_raw(node->proxy));
    nm_node_put(node->parent);
    kfree(node);
    atomic_dec(&nm_node_rcu_pending);
}

static void nm_node_put(struct nm_node *node)
{
    if (node && atomic_dec_and_test(&node->refs)) {
        atomic_inc(&nm_node_rcu_pending);
        call_rcu(&node->rcu, nm_node_rcu_free);
    }
}

static inline void nm_destroy_virtual_inode(struct inode *inode)
{
    struct nm_inode_info *info = READ_ONCE(inode->i_private);
    if (!info) return;

    WRITE_ONCE(inode->i_private, NULL);
    nm_node_put(info->node);
    if (info->r_path.dentry) path_put(&info->r_path);
    kfree_rcu(info, rcu);
}

static inline struct nm_dir_ops *nm_get_dir_ops(struct inode *inode)
{
    struct nm_dir_ops *ops = nm_get_nm_iop(smp_load_acquire(&inode->i_op));
    return ops ? ops : nm_get_nm_fop(smp_load_acquire(&inode->i_fop));
}

static inline void nm_destroy_hijacked_inode(struct inode *inode)
{
    struct nm_dir_ops *ops = nm_get_dir_ops(inode);
    struct nm_node *node;

    if (!ops || !(node = xchg(&ops->node, NULL))) return;

    if (inode->i_op == &ops->fake_iop) smp_store_release(&inode->i_op, ops->orig_iop);
    if (inode->i_fop == &ops->fake_fop) smp_store_release(&inode->i_fop, ops->orig_fop);
    nm_node_put(node);
    kfree_rcu(ops, rcu);
}

/** Dentry revalidation **/
static __always_inline int nm_revalidate_backing_child(struct inode *parent_inode, struct inode *inode,
                                       const struct qstr *name, struct dentry *dentry,
                                       struct nm_inode_info *info, unsigned int flags)
{
    struct nm_inode_info *pinfo = READ_ONCE(parent_inode->i_private);
    struct inode *b_dir = pinfo ? pinfo->r_inode : NULL;
    struct dentry *backing_parent, *pinned, *backing;
    int mask = MAY_EXEC, ret;
    unsigned int dflags;
    unsigned int *hash_out = NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
    unsigned int hash;
    hash_out = &hash;
#endif
    bool valid, rcu_walk = flags & LOOKUP_RCU;

    if (!b_dir) return nm_drop_dentry(dentry, flags);
    backing_parent = pinfo->r_path.dentry;
    if ((READ_ONCE(backing_parent->d_flags) & (DCACHE_OP_HASH | DCACHE_OP_COMPARE)) &&
        !nm_backing_exact_names(b_dir))
        goto slow_lookup;

    if (flags & LOOKUP_RCU) mask |= MAY_NOT_BLOCK;
    if ((ret = nm_inode_permission(b_dir, mask))) return (flags & LOOKUP_RCU) ? -ECHILD : ret;

    pinned = info->r_path.dentry;
    if (!pinned || !nm_backing_name_matches(pinned, backing_parent, name, &dflags, hash_out, rcu_walk))
        goto slow_lookup;

    ret = 1;
    if (unlikely(dflags & DCACHE_OP_REVALIDATE)) {
        const struct dentry_operations *dops = READ_ONCE(pinned->d_op);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
        ret = nm_call_orig_revalidate(dops, b_dir,
            &(struct qstr){ .name = name->name, .len = name->len, .hash = hash },
            pinned, flags & LOOKUP_RCU);
#else
        ret = nm_call_orig_revalidate(dops, b_dir, name, pinned, flags & LOOKUP_RCU);
#endif
    }
    if (ret > 0) {
        valid = d_is_positive(pinned) && nm_inode_matches_attrs(inode, info->r_inode);
        return valid ? 1 : nm_drop_dentry(dentry, flags);
    }
    if (flags & LOOKUP_RCU) return -ECHILD;
    if (ret < 0) return ret;
    d_invalidate(pinned);

slow_lookup:
    if (flags & LOOKUP_RCU) return -ECHILD;
    backing = nm_lookup_one_len_unlocked(name->name, backing_parent, name->len);
    if (IS_ERR(backing)) return PTR_ERR(backing);
    valid = backing == info->r_path.dentry && d_is_positive(backing) && nm_inode_matches_attrs(inode, info->r_inode);
    dput(backing);
    return valid ? 1 : nm_drop_dentry(dentry, flags);
}

static int nm_d_revalidate_common(struct inode *parent_inode, const struct qstr *name, struct dentry *dentry, unsigned int flags)
{
    struct nm_node *parent_node = NULL;
    struct inode *inode = READ_ONCE(dentry->d_inode);
    struct nm_dir_ops *iop = NULL;
    const struct dentry_operations *orig_dops;
    bool has_rule = false, match_rule = false, rcu_walk = flags & LOOKUP_RCU;

    if (unlikely(!parent_inode)) return 1;
    const struct inode_operations *inode_iop = inode ? READ_ONCE(inode->i_op) : NULL;
    bool is_virtual = inode_iop == &nm_file_iops || inode_iop == &nm_dir_iops;
    if ((flags & LOOKUP_RENAME_TARGET) && is_virtual)
        return rcu_walk ? -ECHILD : -EPERM;

    /* LOOKUP_RCU callers already hold the VFS read-side section. */
    if (!rcu_walk) rcu_read_lock();
    const struct inode_operations *parent_iop = rcu_dereference(parent_inode->i_op);
    if (parent_iop == &nm_dir_iops) {
        struct nm_inode_info *pinfo = rcu_dereference(parent_inode->i_private);
        parent_node = pinfo ? pinfo->node : NULL;
    } else if ((iop = nm_get_nm_iop(parent_iop))) {
        parent_node = rcu_dereference(iop->node);
    }

    struct nm_inode_info *bound = is_virtual ? rcu_dereference(inode->i_private) : NULL;
    if (unlikely(!bound && (!parent_node || !rcu_access_pointer(parent_node->children))))
        goto passthrough;

    struct nm_node *node = bound ? bound->node : NULL;
    struct nm_rule_array *arr;
    if (!node || READ_ONCE(node->parent) != parent_node || !nm_child_matches(node, name->name, name->len) ||
        !(arr = rcu_dereference(node->rules))) {
        node = nm_child_lookup(parent_node, name->name, name->len);
        arr = node ? rcu_dereference(node->rules) : NULL;
    }
    if (arr) {
        uid_t fsuid = 0;

        if (unlikely(nm_uid_check_live())) {
            fsuid = current_fsuid().val;
            if (nm_check_uid_blocked_rcu(fsuid)) goto resolved;
        } else if (arr->uid_count) {
            fsuid = current_fsuid().val;
        }
        struct nm_rule *rule = nm_select_rule_from_array(arr, fsuid);
        if (rule) {
            has_rule = true;
            if (rule->flags & NM_FLAG_WHITEOUT) match_rule = !inode;
            else if (is_virtual) {
                if (rule->flags & NM_FLAG_IS_DIR)
                    match_rule = nm_dir_binding_matches_rule(inode, bound, rule, node);
                else if (inode_iop == &nm_file_iops)
                    match_rule = nm_binding_matches_rule(inode, bound, rule);
            }
        }
    }

resolved:
    if (!has_rule && !is_virtual) goto passthrough;
    if (!rcu_walk) rcu_read_unlock();
    if (match_rule) return 1;
    if (!has_rule && bound && bound->backing_child)
        return nm_revalidate_backing_child(parent_inode, inode, name, dentry, bound, flags);
    return nm_drop_dentry(dentry, flags);

passthrough:
    orig_dops = nm_get_orig_dops(iop);
    if (!rcu_walk) rcu_read_unlock();
    return nm_call_orig_revalidate(orig_dops, parent_inode, name, dentry, flags);
}


/** Inode cache **/
static int nm_cached_inode_set(struct inode *inode, void *data) { return 0; }
static int nm_cached_inode_test(struct inode *inode, void *data)
{
    struct nm_rule_info *rule = data;
    return nm_inode_is_virtual(inode) && nm_inode_matches_binding(inode, &rule->r_path, rule->node, rule->flags & NM_FLAG_OPAQUE);
}

/** Path rebinding **/
static int nm_rebind_path(struct nm_rule_info *rule_info)
{
    struct dentry *dentry = rule_info->r_path.dentry;
    struct inode *old_inode = READ_ONCE(dentry->d_inode), *new_inode;
    struct dentry *parent, *new;
    umode_t mode;
    const char *name;
    unsigned seq;
    u16 len;

    if (old_inode && old_inode->i_nlink) return 0;

    if (old_inode) mode = old_inode->i_mode & S_IFMT;
    else if (rule_info->flags & NM_FLAG_WHITEOUT) return -ENOENT;
    else if (rule_info->flags & NM_FLAG_IS_DIR) mode = S_IFDIR;
    else mode = S_IFREG;

    for (;;) {
        seq = raw_seqcount_begin(&dentry->d_seq);
        parent = dget_parent(dentry);
        name = dentry->d_name.name;
        len = dentry->d_name.len;
        if (!read_seqcount_retry(&dentry->d_seq, seq)) break;
        dput(parent);
    }

    if (!d_backing_inode(parent)) {
        dput(parent);
        return -ENOENT;
    }

    new = nm_lookup_one_len_unlocked(name, parent, len);
    dput(parent);
    if (IS_ERR(new)) return PTR_ERR(new);

    new_inode = d_backing_inode(new);
    if (!d_is_positive(new) || new->d_sb != dentry->d_sb || !new_inode || nm_inode_is_virtual(new_inode)
        || d_mountpoint(new) || ((new_inode->i_mode ^ mode) & S_IFMT)) {
        dput(new);
        return -ENOENT;
    }

    dput(rule_info->r_path.dentry);
    rule_info->r_path.dentry = new;
    return 0;
}

/** Rule materialization **/
static struct dentry *nm_materialize_rule(struct inode *dir, struct dentry *dentry, struct nm_rule_info *rule_info, unsigned int flags)
{
    struct nm_inode_info *info = NULL;
    struct inode *inode;
    struct dentry *res = ERR_PTR(rule_info->backing_child ? -ENOMEM : -ENODATA);
    bool private_dir = rule_info->backing_child && S_ISDIR(d_inode(rule_info->r_path.dentry)->i_mode);

    if (rule_info->flags & NM_FLAG_WHITEOUT) goto negative_dentry;
    if (flags & LOOKUP_RENAME_TARGET) { res = ERR_PTR(-EPERM); goto out; }
    if (rule_info->r_path.dentry && !rule_info->backing_child) {
        int err = nm_rebind_path(rule_info);
        if (err == -ENOENT) goto negative_dentry;
        if (err) { res = ERR_PTR(err); goto out; }
    }

    if (private_dir) inode = new_inode(dir->i_sb);
    else inode = iget5_locked(dir->i_sb, rule_info->key, nm_cached_inode_test, nm_cached_inode_set, rule_info);
    if (!inode) goto out;

    if (private_dir || nm_inode_is_new(inode)) {
        if (!(info = kmalloc(sizeof(*info), GFP_KERNEL))) {
            if (private_dir) iput(inode);
            else iget_failed(inode);
            goto out;
        }
        *info = (struct nm_inode_info){
            .r_path = rule_info->r_path, .node = rule_info->node,
            .opaque = rule_info->flags & NM_FLAG_OPAQUE,
            .backing_child = rule_info->backing_child,
        };
        nm_init_prealloc_inode(inode, info, rule_info->v_ino);
#ifdef CONFIG_LOCKDEP
        if (S_ISDIR(inode->i_mode))
            lockdep_set_class(&inode->i_rwsem, &nm_virtual_dir_lock_key);
#endif
        if (!private_dir) unlock_new_inode(inode);
    }
    res = d_splice_alias(inode, dentry);
    if (!IS_ERR(res))
        nm_hijack_dentry_ops(dir, res ? res : dentry, true);
    if (info) return res;
    goto out;

negative_dentry:
    nm_hijack_dentry_ops(dir, dentry, true);
    d_drop(dentry);
    res = NULL;
out:
    nm_node_put(rule_info->node);
    if (rule_info->r_path.dentry) path_put(&rule_info->r_path);
    return res;
}

/** Iterate / Readdir **/
#define NM_CURSOR_MAGIC 0x4E4D4343U /* "NMCC" */
struct nm_dir_cursor {
    u32 magic;
    u32 index;
    void *orig_priv;
    bool dedupe;
};

static inline struct nm_dir_cursor *nm_dir_cursor_of(struct file *file)
{
    struct nm_dir_cursor *cur = file->private_data;
    return (cur && (uintptr_t)cur >= TASK_SIZE && !((uintptr_t)cur & 3) &&
            cur->magic == NM_CURSOR_MAGIC) ? cur : NULL;
}

static struct nm_dir_cursor *nm_dir_cursor_new(struct file *file, u32 index, bool dedupe)
{
    struct nm_dir_cursor *cur = kmalloc(sizeof(*cur), GFP_KERNEL);
    if (!cur) return NULL;
    cur->magic = NM_CURSOR_MAGIC;
    cur->index = index;
    cur->orig_priv = file->private_data;
    cur->dedupe = dedupe;
    file->private_data = cur;
    return cur;
}

static loff_t nm_dir_cursor_llseek(struct file *file, loff_t offset, int whence, loff_t (*orig_llseek)(struct file *, loff_t, int))
{
    struct nm_dir_cursor *cur = nm_dir_cursor_of(file);
    if (cur) {
        if (whence == SEEK_CUR && !offset) return (loff_t)cur->index + 1;
        if (whence == SEEK_SET && offset > 0 && offset <= INT_MAX) {
            cur->index = (u32)offset - 1;
            file->f_pos = offset;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
            file->f_version = 0;
#endif
            return offset;
        }
        file->private_data = cur->orig_priv;
        kfree(cur);
    }
    return orig_llseek(file, offset, whence);
}

struct nm_proxy_ctx {
    struct dir_context ctx;
    struct dir_context *orig_ctx;
    struct nm_node *dir_node;
    char fast_name[NAME_MAX + 1];
    u64 bloom[2];
    u32 hashes[16];
    u16 fast_len;
    int idx_count;
    bool has_idx;
    uid_t fsuid;
    bool stopped;
    bool emitted;
    bool native_view;
    bool dedupe;
};

static inline bool nm_stock_dirent_matches_f(struct nm_node *node, u8 flags)
{
    return (flags & (NM_NODE_STOCK_EXISTS | NM_NODE_STOCK_SAME_TYPE)) ==
           (NM_NODE_STOCK_EXISTS | NM_NODE_STOCK_SAME_TYPE) && node->v_ino == node->stock_ino;
}

static inline bool nm_stock_dirent_matches(struct nm_node *node)
{
    return nm_stock_dirent_matches_f(node, node->flags);
}

static bool nm_rule_needs_readdir_f(struct nm_node *node, struct nm_rule *rule, u8 flags)
{
    struct inode *i = rule->r_path.dentry ? d_backing_inode(rule->r_path.dentry) : NULL;
    if (rule->flags & NM_FLAG_WHITEOUT)
        return !(flags & NM_NODE_STOCK_ABSENT);
    return !(flags & NM_NODE_NATIVE_FILE) || rule->flags || !i || !S_ISREG(i->i_mode);
}

static bool nm_rule_needs_readdir(struct nm_node *node, struct nm_rule *rule)
{
    return nm_rule_needs_readdir_f(node, rule, node->flags);
}

static inline bool nm_proxy_hides(struct nm_proxy_ctx *proxy, struct nm_node *node, struct nm_rule *rule)
{
    return rule && (!proxy->native_view || (nm_rule_needs_readdir(node, rule) &&
           (!proxy->dedupe || (rule->flags & NM_FLAG_WHITEOUT) || !nm_stock_dirent_matches(node))));
}

static NM_ACTOR_RET nm_actor_proxy(struct dir_context *ctx, const char *name, int namelen, loff_t offset, u64 ino, unsigned int d_type)
{
    struct nm_proxy_ctx *proxy = container_of(ctx, struct nm_proxy_ctx, ctx);
    struct dir_context *orig_ctx = proxy->orig_ctx;
    NM_ACTOR_RET ret;

    if (likely(namelen > 0 && !(namelen <= 2 && name[0] == '.' && (namelen == 1 || name[1] == '.')))) {
        bool hide = false;

        if (proxy->fast_len) {
            if (proxy->fast_len == namelen && !memcmp(name, proxy->fast_name, namelen)) {
                rcu_guard();
                struct nm_node *node = nm_child_lookup(proxy->dir_node, name, namelen);

                hide = nm_proxy_hides(proxy, node, node ? nm_select_rule(node, proxy->fsuid) : NULL);
            }
        } else if (proxy->dedupe && proxy->has_idx) {
            bool maybe;

            if (proxy->idx_count <= 16) {
                u32 hash = nm_name_hash(name, namelen);

                maybe = false;
                for (int i = 0; i < proxy->idx_count; i++) {
                    if (proxy->hashes[i] == hash) {
                        maybe = true;
                        break;
                    }
                }
            } else {
                u32 hash = nm_name_hash(name, namelen);

                maybe = ((proxy->bloom[0] >> (hash & 63)) & 1) &&
                        ((proxy->bloom[1] >> ((hash >> 6) & 63)) & 1);
            }
            if (maybe) {
                rcu_guard();
                struct nm_node *node = nm_child_lookup(proxy->dir_node, name, namelen);

                hide = nm_proxy_hides(proxy, node, node ? nm_select_rule(node, proxy->fsuid) : NULL);
            }
        } else {
            rcu_guard();
            struct nm_node *node = nm_child_lookup(proxy->dir_node, name, namelen);

            hide = nm_proxy_hides(proxy, node, node ? nm_select_rule(node, proxy->fsuid) : NULL);
        }
        if (unlikely(hide)) {
            proxy->ctx.pos = offset;
            return NM_ACTOR_CONTINUE;
        }
    }

    orig_ctx->pos = proxy->ctx.pos;
    ret = orig_ctx->actor(orig_ctx, name, namelen, offset, ino, d_type);
    proxy->ctx.pos = orig_ctx->pos;
    if (unlikely(ret != NM_ACTOR_CONTINUE)) proxy->stopped = true;
    else proxy->emitted = true;

    return ret;
}

static inline unsigned char nm_mode_to_dtype(umode_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:  return DT_REG;
	case S_IFDIR:  return DT_DIR;
	case S_IFLNK:  return DT_LNK;
	case S_IFCHR:  return DT_CHR;
	case S_IFBLK:  return DT_BLK;
	case S_IFIFO:  return DT_FIFO;
	case S_IFSOCK: return DT_SOCK;
	default:       return DT_UNKNOWN;
	}
}

static inline void nm_emit_virtual_children(struct file *file, struct dir_context *ctx, struct nm_node *dir_node, uid_t fsuid,
                                            bool native_view, bool dedupe, struct nm_dir_cursor *cur)
{
    if (unlikely(!dir_node)) return;

    char name_buf[NAME_MAX + 1] _uninitialized;
    u32 id = cur ? cur->index : 0;
    for (;; id++) {
        int name_len = 0;
        unsigned long v_ino = 0;
        unsigned char d_type = DT_UNKNOWN;
        bool do_emit = false;

        rcu_read_lock();
        struct nm_child_array *array = rcu_dereference(dir_node->children);
        if (array) {
            struct nm_child *entries = nm_entries(array);
            for (; id < (u32)array->count; id++) {
                struct nm_node *node = entries[id].node;
                struct nm_rule *rule = nm_select_rule(node, fsuid);
                if (!rule || (rule->flags & NM_FLAG_WHITEOUT) || (dedupe && nm_stock_dirent_matches(node)) ||
                    (native_view && !nm_rule_needs_readdir(node, rule))) continue;
                name_len = node->name_len;
                if (likely(name_len <= NAME_MAX)) {
                    memcpy(name_buf, nm_node_name(node), name_len);
                    v_ino = node->v_ino;
                    d_type = rule->d_type;
                    do_emit = true;
                    break;
                }
            }
        }
        rcu_read_unlock();
        if (!do_emit) {
            if (cur) ctx->pos = (loff_t)id + 1;
            break;
        }
        if (!cur && !(cur = nm_dir_cursor_new(file, id, dedupe))) return;
        ctx->pos = (loff_t)(id + 1);
        if (unlikely(!dir_emit(ctx, name_buf, name_len, v_ino, d_type))) break;
    }
    if (cur) cur->index = id;
}

static int nm_iterate_backing(struct file *file, struct file *real_file, struct dir_context *ctx,
                              const struct file_operations *fop)
{
    if (file == real_file) return nm_call_iterate(file, ctx, fop);
    struct inode *inode = file_inode(real_file);
    bool shared = fop->iterate_shared != NULL;
    int ret;
    if (shared) inode_lock_shared(inode);
    else inode_lock(inode);
    ret = IS_DEADDIR(inode) ? -ENOENT : nm_call_iterate(real_file, ctx, fop);
    if (shared) inode_unlock_shared(inode);
    else inode_unlock(inode);
    return ret;
}

static int nm_iterate_view(struct file *file, struct dir_context *ctx, const struct file_operations *fop,
                           struct nm_node *dir_node, bool native_view, bool opaque, uid_t fsuid, bool uid_blocked)
{
    struct file *real_file = native_view ? file : file->private_data;
    int res = 0;
    bool dedupe = false;

    if ((opaque && !uid_blocked) || !real_file) {
        if (ctx->pos < 2 && !dir_emit_dots(file, ctx)) return 0;
        goto emit_virtual;
    }
    if (uid_blocked || !dir_node || !rcu_access_pointer(dir_node->children))
        return nm_iterate_backing(file, real_file, ctx, fop);

    int needs_proxy_count = READ_ONCE(dir_node->needs_proxy_count);
    struct inode *real_inode = file_inode(real_file);
    struct super_block *sb = real_inode->i_sb;
    bool immutable = nm_is_immutable_fs(sb);
    bool no_proxy = !needs_proxy_count && native_view &&
                    ((sb->s_magic != EXT4_SUPER_MAGIC && sb->s_magic != F2FS_SUPER_MAGIC) || sb_rdonly(sb));
    dedupe = native_view && nm_is_native_fs_supported(sb);
    loff_t prev_pos;
    if (no_proxy) goto iterate_direct;

    struct nm_proxy_ctx proxy_ctx;

    proxy_ctx.ctx.actor = nm_actor_proxy;
    proxy_ctx.ctx.pos = ctx->pos;
    proxy_ctx.orig_ctx = ctx;
    proxy_ctx.dir_node = dir_node;
    proxy_ctx.fast_len = 0;
    proxy_ctx.idx_count = 0;
    proxy_ctx.has_idx = false;
    proxy_ctx.fsuid = fsuid;
    proxy_ctx.stopped = false;
    proxy_ctx.emitted = false;
    proxy_ctx.native_view = native_view;
    proxy_ctx.dedupe = dedupe;
    bool skip_proxy = false;
    if (dedupe && needs_proxy_count > 0) {
        rcu_guard();
        struct nm_proxy_index *idx = rcu_dereference(dir_node->proxy);

        if (idx) {
            proxy_ctx.has_idx = true;
            proxy_ctx.idx_count = idx->count;
            proxy_ctx.bloom[0] = idx->bloom[0];
            proxy_ctx.bloom[1] = idx->bloom[1];
            if (idx->count == 1) {
                struct nm_node *fn = idx->entries[0].node;

                if (fn->name_len <= NAME_MAX) {
                    proxy_ctx.fast_len = fn->name_len;
                    memcpy(proxy_ctx.fast_name, nm_node_name(fn), fn->name_len);
                }
            }
            if (idx->count <= 16) {
                for (int i = 0; i < idx->count; i++)
                    proxy_ctx.hashes[i] = idx->entries[i].hash;
            }
            if (immutable) {
                skip_proxy = true;
                for (int i = 0; i < idx->count; i++) {
                    struct nm_node *cand = idx->entries[i].node;

                    if (nm_proxy_hides(&proxy_ctx, cand, nm_select_rule(cand, fsuid))) {
                        skip_proxy = false;
                        break;
                    }
                }
            }
        }
    }
    if (skip_proxy) goto iterate_direct;
    do {
        prev_pos = proxy_ctx.ctx.pos;
        res = nm_iterate_backing(file, real_file, &proxy_ctx.ctx, fop);
        ctx->pos = proxy_ctx.ctx.pos;
    } while (!res && !proxy_ctx.stopped && !proxy_ctx.emitted && ctx->pos != prev_pos &&
             (!immutable || ctx->pos < i_size_read(real_inode)));
    if (res < 0 || proxy_ctx.stopped) return res;
    if (immutable) {
        if (ctx->pos < i_size_read(real_inode)) return res;
    } else if (ctx->pos != prev_pos) {
        return res;
    }
    goto emit_virtual;

iterate_direct:
    prev_pos = ctx->pos;
    res = nm_iterate_backing(file, real_file, ctx, fop);
    if (res < 0) return res;
    if (immutable) {
        if (ctx->pos < i_size_read(real_inode)) return res;
    } else if (ctx->pos != prev_pos) {
        return res;
    }

emit_virtual:
    if (likely(!uid_blocked))
        nm_emit_virtual_children(file, ctx, dir_node, fsuid, native_view, dedupe, NULL);
    return res;
}

/*** i_op / s_op / f_op Hijacking Hooks ***/
static struct dentry *nm_hijacked_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    const struct inode_operations *orig_iop;
    struct nm_rule_info rule_info _uninitialized;
    struct nm_dir_ops *nm_iop = NULL;
    struct dentry *res, *target;
    bool found = false, has_node = false, sb_pseudo = false;

    rcu_read_lock();
    orig_iop = rcu_dereference(dir->i_op);
    if (likely((nm_iop = nm_get_nm_iop(orig_iop)))) {
        orig_iop = nm_iop->orig_iop;
        sb_pseudo = nm_iop->sb_pseudo;
        struct nm_node *dir_node = rcu_dereference(nm_iop->node);
        struct nm_node *node = nm_child_lookup(dir_node, dentry->d_name.name, dentry->d_name.len);
        has_node = node != NULL;
        if (has_node) found = nm_resolve_rule_from_node(node, &rule_info, NULL);
    }
    rcu_read_unlock();

    if (found)
        return nm_materialize_rule(dir, dentry, &rule_info, flags);

    if (likely(orig_iop && orig_iop->lookup)) {
        target = (res = orig_iop->lookup(dir, dentry, flags)) ? res : dentry;
        if (likely(!IS_ERR(target)) && has_node && !sb_pseudo)
            nm_hijack_dentry_ops(dir, target, false);
        return res;
    }
    return ERR_PTR(-EOPNOTSUPP);
}

static loff_t nm_hijacked_dir_llseek(struct file *file, loff_t offset, int whence)
{
    return nm_dir_cursor_llseek(file, offset, whence, nm_get_nm_fop(file->f_op)->orig_fop->llseek);
}

static int nm_hijacked_iterate_dir(struct file *file, struct dir_context *ctx)
{
    const struct file_operations *orig_fop;
    struct nm_node *n, *dir_node = NULL;
    struct nm_dir_ops *nm_fop;
    struct nm_dir_cursor *cur = nm_dir_cursor_of(file);
    bool opaque = false;
    int ret = 0;

    rcu_read_lock();
    orig_fop = rcu_dereference(file->f_op);
    if ((nm_fop = nm_get_nm_fop(orig_fop))) {
        orig_fop = nm_fop->orig_fop;
        if (orig_fop && (n = rcu_dereference(nm_fop->node)) && rcu_access_pointer(n->children) &&
            (READ_ONCE(n->readdir_count) || cur) && atomic_inc_not_zero(&n->refs))
            dir_node = n;
    }
    rcu_read_unlock();

    if (unlikely(!orig_fop || !dir_node)) {
        if (!orig_fop) return -ENOTDIR;
        if (cur) {
            file->private_data = cur->orig_priv;
            kfree(cur);
        }
        return nm_call_iterate(file, ctx, orig_fop);
    }

    uid_t fsuid = current_fsuid().val;
    bool uid_blocked = nm_is_uid_blocked(fsuid);

    if (cur) {
        if (likely(!uid_blocked))
            nm_emit_virtual_children(file, ctx, dir_node, fsuid, true, cur->dedupe, cur);
    } else {
        if (unlikely(!uid_blocked && (dir_node->flags & NM_NODE_HAS_OPAQUE))) {
            struct nm_rule *rule;
            rcu_guard();
            if ((rule = nm_select_rule(dir_node, fsuid)) && (rule->flags & NM_FLAG_OPAQUE))
                opaque = true;
        }
        ret = nm_iterate_view(file, ctx, orig_fop, dir_node, true, opaque, fsuid, uid_blocked);
    }
    nm_node_put(dir_node);
    return ret;
}

static int nm_hijacked_dir_release(struct inode *inode, struct file *file)
{
    struct nm_dir_ops *nm_fop = nm_get_nm_fop(file->f_op);
    const struct file_operations *orig_fop = nm_fop ? nm_fop->orig_fop : NULL;
    struct nm_dir_cursor *cur = nm_dir_cursor_of(file);
    if (cur) { file->private_data = cur->orig_priv; kfree(cur); }
    return (orig_fop && orig_fop->release) ? orig_fop->release(inode, file) : 0;
}

static int nm_hijacked_unlink(struct inode *dir, struct dentry *dentry)
{
    const struct inode_operations *orig_iop;
    struct nm_dir_ops *nm_iop;
    struct nm_node *dir_node, *node;
    struct nm_rule *rule;
    struct inode *inode = d_inode(dentry);
    uid_t fsuid = current_fsuid().val;
    int ret;

    if (unlikely(!inode))
        return -ENOENT;

    orig_iop = smp_load_acquire(&dir->i_op);
    if ((nm_iop = nm_get_nm_iop(orig_iop)))
        orig_iop = nm_iop->orig_iop;
    if (unlikely(!nm_iop || !nm_inode_is_virtual(inode) || nm_is_uid_blocked(fsuid)))
        goto do_real_unlink;

    if (!mutex_trylock(&nm_mutex)) return -EBUSY;
    dir_node = rcu_dereference_protected(nm_iop->node, lockdep_is_held(&nm_mutex));
    node = nm_find_child(dir_node, dentry->d_name.name, dentry->d_name.len);
    if (unlikely(!node || !(rule = nm_select_rule(node, fsuid)) || (!rule->target_uid && !rule->uid_end))) {
        mutex_unlock(&nm_mutex);
        goto do_real_unlink;
    }

    ret = nm_del_rule_locked(node->path, node->path_len, rule->target_uid, rule->uid_end, rule->deny_start, rule->deny_end);
    mutex_unlock(&nm_mutex);
    if (ret)
        return ret;

    d_drop(dentry);
    return 0;

do_real_unlink:
    if (nm_inode_is_virtual(inode)) return -ENOENT;
    if (orig_iop && orig_iop->unlink)
        return orig_iop->unlink(dir, dentry);
    return -EPERM;
}

static inline const struct inode_operations *nm_get_real_iop(struct inode *dir)
{
    const struct inode_operations *iop = smp_load_acquire(&dir->i_op);
    struct nm_dir_ops *ops = nm_get_nm_iop(iop);
    return ops ? ops->orig_iop : iop;
}

static int nm_hijacked_rename(IDMAP_ARG struct inode *old_dir, struct dentry *old_dentry,
                               struct inode *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    const struct inode_operations *orig_iop;
    struct inode *old_inode = d_inode(old_dentry);
    struct inode *new_inode = d_inode(new_dentry);

    if ((old_inode && nm_inode_is_virtual(old_inode)) || (new_inode && nm_inode_is_virtual(new_inode)))
        return -EPERM;

    orig_iop = nm_get_real_iop(old_dir);
    if (orig_iop && orig_iop->rename)
        return orig_iop->rename(IDMAP_CALL old_dir, old_dentry, new_dir, new_dentry, flags);
    return -EPERM;
}

static int nm_hijacked_rmdir(struct inode *dir, struct dentry *dentry)
{
    const struct inode_operations *orig_iop;
    struct inode *inode = d_inode(dentry);
    if (inode && nm_inode_is_virtual(inode))
        return -EPERM;
    orig_iop = nm_get_real_iop(dir);
    if (orig_iop && orig_iop->rmdir)
        return orig_iop->rmdir(dir, dentry);
    return -EPERM;
}

static int nm_hijacked_link(struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    const struct inode_operations *orig_iop;
    struct inode *inode = d_inode(old_dentry);

    if (inode && nm_inode_is_virtual(inode))
        return -EPERM;
    orig_iop = nm_get_real_iop(dir);
    if (orig_iop && orig_iop->link)
        return orig_iop->link(old_dentry, dir, new_dentry);
    return -EPERM;
}

static int nm_hijacked_drop_inode(struct inode *inode)
{
    struct nm_sop *nm_sop;
    if (nm_inode_is_virtual(inode)) return 1;

    nm_sop = nm_get_nm_sop(smp_load_acquire(&inode->i_sb->s_op));
    if (nm_sop && nm_sop->orig_sop && nm_sop->orig_sop->drop_inode)
        return nm_sop->orig_sop->drop_inode(inode);

    return !inode->i_nlink || inode_unhashed(inode);
}

static void nm_hijacked_evict_inode(struct inode *inode)
{
    struct nm_sop *nm_sop;

    if (nm_inode_is_virtual(inode)) {
        nm_destroy_virtual_inode(inode);
        truncate_inode_pages_final(&inode->i_data);
        clear_inode(inode);
        return;
    }
    nm_destroy_hijacked_inode(inode);
    nm_sop = nm_get_nm_sop(smp_load_acquire(&inode->i_sb->s_op));
    if (nm_sop && nm_sop->orig_sop && nm_sop->orig_sop->evict_inode) {
        nm_sop->orig_sop->evict_inode(inode);
    } else {
        truncate_inode_pages_final(&inode->i_data);
        clear_inode(inode);
    }
}

static void nm_hijacked_put_super(struct super_block *sb)
{
    const struct super_operations *orig_sop;
    struct nm_sop *nm_sop;

    mutex_lock(&nm_mutex);
    orig_sop = smp_load_acquire(&sb->s_op);
    if ((nm_sop = nm_get_nm_sop(orig_sop))) {
        orig_sop = nm_sop->orig_sop;
        if (nm_sop->sb == sb) nm_unhook_superblock_locked(nm_sop);
    }
    mutex_unlock(&nm_mutex);

    if (orig_sop && orig_sop->put_super)
        orig_sop->put_super(sb);
}

/*** file / inode / superblock operations ***/

/** File operations **/
static int noinline nm_open_real_file(struct inode *inode, struct file *file, struct nm_inode_info *info)
{
    struct file *real_file = dentry_open(&info->r_path, (file->f_flags & ~(O_CREAT | O_EXCL | O_NOCTTY)), file->f_cred);
    if (IS_ERR(real_file)) return PTR_ERR(real_file);

    if (!S_ISDIR(inode->i_mode)) nm_sync_inode_size(inode, file_inode(real_file));
    file->private_data = real_file;
    return 0;
}

static int nm_open(struct inode *inode, struct file *file)
{
    struct nm_inode_info *info = inode->i_private;
    struct inode *r_inode;

    if (unlikely(!info)) return -ENODEV;
    if (unlikely(!info->r_path.dentry)) {
        file->private_data = NULL;
        return 0;
    }

    if ((r_inode = info->r_inode) && r_inode->i_nlink && nm_can_read_direct(file, info, r_inode)) {
        nm_sync_inode_size(inode, r_inode);
        file->private_data = NULL;
        return 0;
    }

    return nm_open_real_file(inode, file, info);
}

static int noinline nm_release_real_file(struct file *file)
{
    fput(file->private_data);
    file->private_data = NULL;
    return 0;
}

static int nm_release(struct inode *inode, struct file *file)
{
    struct nm_dir_cursor *cur;

    if (S_ISDIR(inode->i_mode) && (cur = nm_dir_cursor_of(file))) {
        file->private_data = cur->orig_priv;
        kfree(cur);
    }
    if (likely(!file->private_data))
        return 0;
    return nm_release_real_file(file);
}

static loff_t nm_llseek(struct file *file, loff_t offset, int whence)
{
    struct file *real_file = file->private_data;
	loff_t ret;

    if (real_file) {
        real_file->f_pos = file->f_pos;
        ret = vfs_llseek(real_file, offset, whence);
        if (likely(ret >= 0)) {
            file->f_pos = real_file->f_pos;
            if (whence == SEEK_END || whence == SEEK_DATA || whence == SEEK_HOLE)
                nm_sync_inode_size(file_inode(file), file_inode(real_file));
        }
        return ret;
    }

	ret = generic_file_llseek(file, offset, whence);
    if (ret >= 0 && (whence == SEEK_END || whence == SEEK_DATA || whence == SEEK_HOLE)) {
        struct inode *inode = file_inode(file);
        struct nm_inode_info *info = READ_ONCE(inode->i_private);
        struct inode *r_inode = info ? READ_ONCE(info->r_inode) : NULL;
        if (r_inode) nm_sync_inode_size(inode, r_inode);
    }
    return ret;
}

static ssize_t nm_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
    struct file *file = iocb->ki_filp;
    struct file *real_file = file->private_data;
    ssize_t ret;

    if (!real_file) {
        if (unlikely(iocb->ki_flags & IOCB_DIRECT)) return -EINVAL;
        return generic_file_read_iter(iocb, to);
    }
    ssize_t (*read_iter)(struct kiocb *, struct iov_iter *) = real_file->f_op->read_iter;
    if (!read_iter) return -EINVAL;
    if (unlikely(!is_sync_kiocb(iocb) && (iocb->ki_flags & IOCB_DIRECT))) return -EOPNOTSUPP;

    iocb->ki_filp = real_file;
    ret = read_iter(iocb, to);
    iocb->ki_filp = file;

    return ret;
}

static ssize_t nm_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
    struct file *file = iocb->ki_filp;
    struct file *real_file = file->private_data;
    ssize_t ret;
    ssize_t (*write_iter)(struct kiocb *, struct iov_iter *) = real_file ? real_file->f_op->write_iter : NULL;
    if (!write_iter) return -EINVAL;
    if (unlikely(!is_sync_kiocb(iocb) && (iocb->ki_flags & IOCB_DIRECT))) return -EOPNOTSUPP;

    iocb->ki_filp = real_file;
    ret = write_iter(iocb, from);
    iocb->ki_filp = file;
    if (ret > 0) nm_sync_inode_size(file_inode(file), file_inode(real_file));

    return ret;
}

static long nm_ioctl(struct file *filp, unsigned int cmd, unsigned long arg, bool compat)
{
    struct inode *inode = file_inode(filp);
    struct nm_inode_info *info = inode->i_private;
    struct file *real_file = filp->private_data;
    if (real_file) return nm_call_ioctl(real_file, cmd, arg, compat);

    switch (cmd) {
    case FIONREAD: {
        loff_t avail = i_size_read(inode) - filp->f_pos;
        if (avail < 0) avail = 0;
        int bytes = (avail > INT_MAX) ? INT_MAX : (int)avail;
        return put_user(bytes, (int __user *)arg);
    }

    case FIOQSIZE: {
        loff_t res = ((loff_t)inode->i_blocks << 9) + inode->i_bytes;
        return copy_to_user((void __user *)arg, &res, sizeof(res)) ? -EFAULT : 0;
    }

#ifdef CONFIG_COMPAT
    case FS_IOC32_GETFLAGS:
#endif
    case FS_IOC_GETFLAGS: {
        struct inode *r_inode = info ? info->r_inode : NULL;
        int __user *out = (int __user *)arg;
        unsigned int flags = 0;
#ifdef CONFIG_COMPAT
        if (compat) out = compat_ptr(arg);
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 13, 0)
        if (r_inode && (r_inode->i_fop->unlocked_ioctl
#ifdef CONFIG_COMPAT
                        || r_inode->i_fop->compat_ioctl
#endif
                       )) break;
#endif
        if (r_inode) {
            if (IS_SYNC(r_inode)) flags |= FS_SYNC_FL;
            if (IS_APPEND(r_inode)) flags |= FS_APPEND_FL;
            if (IS_IMMUTABLE(r_inode)) flags |= FS_IMMUTABLE_FL;
            if (IS_NOATIME(r_inode)) flags |= FS_NOATIME_FL;
            #ifdef FS_VERITY_FL
            if (IS_VERITY(r_inode)) flags |= FS_VERITY_FL;
            #endif
        }
        return put_user(flags, out);
    }

    case FS_IOC_GETVERSION:
        return put_user(inode->i_generation, (int __user *)arg);

#ifdef CONFIG_COMPAT
    case FS_IOC32_GETVERSION:
        return put_user(inode->i_generation, (compat_uint_t __user *)arg);
#endif

    case FIGETBSZ:
        return put_user(inode->i_sb->s_blocksize, (int __user *)arg);

    default:
        break;
    }

    if (info && info->r_path.dentry) {
        struct file *target_filp = dentry_open(&info->r_path, (filp->f_flags & ~O_ACCMODE) | O_LARGEFILE, filp->f_cred);
        if (IS_ERR(target_filp)) return PTR_ERR(target_filp);
        long ret = nm_call_ioctl(target_filp, cmd, arg, compat);
        fput(target_filp);
        return ret;
    }

    return -ENOTTY;
}

static long nm_unlocked_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    return nm_ioctl(file, cmd, arg, false);
}

#ifdef CONFIG_COMPAT
static long nm_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    return nm_ioctl(file, cmd, arg, true);
}
#endif

static ssize_t nm_splice_read(struct file *in, loff_t *ppos, struct pipe_inode_info *pipe,
                              size_t len, unsigned int flags)
{
    struct file *real_file = in->private_data;

    if (!real_file) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 5, 0)
        return filemap_splice_read(in, ppos, pipe, len, flags);
#else
        return generic_file_splice_read(in, ppos, pipe, len, flags);
#endif
    }
    if (!real_file->f_op->splice_read) return -EINVAL;
    return real_file->f_op->splice_read(real_file, ppos, pipe, len, flags);
}

static ssize_t nm_splice_write(struct pipe_inode_info *pipe, struct file *out,
                               loff_t *ppos, size_t len, unsigned int flags)
{
    struct file *real_file = out->private_data;
    if (!real_file) return 0;
    if (!real_file->f_op->splice_write) return -EINVAL;
    return real_file->f_op->splice_write(pipe, real_file, ppos, len, flags);
}

static int nm_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
    struct file *real_file = file->private_data;
    if (!real_file) return file_write_and_wait_range(file, start, end);
    if (!real_file->f_op->fsync) return -EINVAL;
    return real_file->f_op->fsync(real_file, start, end, datasync);
}

/** Inode operations **/
#ifdef CONFIG_FS_POSIX_ACL
static struct posix_acl *nm_get_inode_acl(struct inode *inode, int type
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
                                         , bool rcu
#endif
                                         )
{
    struct nm_inode_info *info = READ_ONCE(inode->i_private);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
    if (rcu) {
        struct inode *r = info ? READ_ONCE(info->r_inode) : NULL;
        struct posix_acl *acl;

        if (!r) return NULL;
        acl = get_cached_acl_rcu(r, type);
        if (!is_uncached_acl(acl)) return acl;
        return IS_POSIXACL(r) ? ERR_PTR(-ECHILD) : NULL;
    }
#endif
    if (!info || !info->r_inode) return NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
    return get_inode_acl(info->r_inode, type);
#else
    return get_acl(info->r_inode, type);
#endif
}
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 13, 0)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
static int nm_fileattr_get(struct dentry *dentry, struct file_kattr *fa)
#else
static int nm_fileattr_get(struct dentry *dentry, struct fileattr *fa)
#endif
{
    struct nm_inode_info *info = d_inode(dentry)->i_private;

    if (!info || !info->r_path.dentry) return -ENOIOCTLCMD;
    return vfs_fileattr_get(info->r_path.dentry, fa);
}
#endif

static ssize_t nm_listxattr(struct dentry *dentry, char *buffer, size_t size)
{
    struct nm_inode_info *info = d_backing_inode(dentry)->i_private;
    struct inode *r_inode;

    if (unlikely(!info)) return -EIO;
    if (!(r_inode = info->r_inode) || !r_inode->i_op->listxattr) return 0;
    return r_inode->i_op->listxattr(info->r_path.dentry, buffer, size);
}

static void nm_sync_inode_bytes(struct inode *v_inode, struct inode *r_inode)
{
    loff_t bytes;

    if (likely(READ_ONCE(v_inode->i_blocks) == READ_ONCE(r_inode->i_blocks) &&
               READ_ONCE(v_inode->i_bytes) == READ_ONCE(r_inode->i_bytes)))
        return;

    bytes = inode_get_bytes(r_inode);
    spin_lock(&v_inode->i_lock);
    inode_set_bytes(v_inode, bytes);
    spin_unlock(&v_inode->i_lock);
}

#ifndef NM_HAS_GETATTR_REQUEST_MASK
static int nm_getattr(struct vfsmount *mnt, struct dentry *dentry, struct kstat *stat)
#else
static int nm_getattr(IDMAP_ARG const struct path *path, struct kstat *stat, u32 request_mask, unsigned int query_flags)
#endif
{
#ifdef NM_HAS_GETATTR_REQUEST_MASK
    struct dentry *dentry = path->dentry;
#endif
    struct inode *r_inode, *v_inode = d_backing_inode(dentry);
    struct nm_inode_info *info = v_inode->i_private;
    bool immutable = false;
    int res = 0;

    if (unlikely(!info)) return -EIO;
    if (nm_is_immutable_fs(v_inode->i_sb)) { immutable = true; goto fill; }
    if (unlikely(!(r_inode = info->r_inode) || !r_inode->i_nlink)) goto fill;
    if (S_ISREG(v_inode->i_mode)) nm_sync_inode_size(v_inode, r_inode);
    nm_sync_inode_bytes(v_inode, r_inode);
    if (!r_inode->i_op || !r_inode->i_op->getattr) goto fill;

#ifndef NM_HAS_GETATTR_REQUEST_MASK
    res = r_inode->i_op->getattr(info->r_path.mnt, info->r_path.dentry, stat);
#else
    res = r_inode->i_op->getattr(IDMAP_PATH(info->r_path) &info->r_path, stat, request_mask, query_flags);
#endif
    if (likely(res == 0)) {
        stat->ino = v_inode->i_ino;
        stat->dev = v_inode->i_sb->s_dev;
        stat->mode = nm_visible_mode(stat->mode);
    }
    return res;

fill:
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    generic_fillattr(IDMAP_CALL request_mask, v_inode, stat);
#else
    generic_fillattr(IDMAP_CALL v_inode, stat);
#endif
    if (immutable && (r_inode = info->r_inode) && READ_ONCE(r_inode->i_nlink) &&
        !nm_is_immutable_fs(r_inode->i_sb)) {
        if (S_ISREG(v_inode->i_mode)) nm_sync_inode_size(v_inode, r_inode);
        nm_sync_inode_bytes(v_inode, r_inode);
        stat->size = i_size_read(r_inode);
        stat->blocks = READ_ONCE(r_inode->i_blocks);
    }
#ifdef NM_HAS_GETATTR_REQUEST_MASK
    if (immutable) {
#ifdef NM_HAS_KSTAT_ATTRIBUTES
        stat->attributes |= STATX_ATTR_IMMUTABLE;
#endif
#ifdef NM_HAS_KSTAT_ATTRIBUTES_MASK
        stat->attributes_mask |= (STATX_ATTR_IMMUTABLE | STATX_ATTR_COMPRESSED);
#endif
    }
#endif
    return 0;
}

static int nm_setattr(IDMAP_ARG struct dentry *dentry, struct iattr *attr)
{
    struct inode *v_inode = d_inode(dentry);
    struct nm_inode_info *info = v_inode->i_private;
    struct inode *r_inode;
    int err;

    if (unlikely(!info)) return -EIO;
    if (!info->r_path.dentry) return 0;

    r_inode = info->r_inode;
    inode_lock(r_inode);
    err = notify_change(IDMAP_CALL info->r_path.dentry, attr, NULL);
    inode_unlock(r_inode);

    if (likely(!err)) {
        if (attr->ia_valid & ATTR_SIZE) nm_sync_inode_size(v_inode, r_inode);
        if (attr->ia_valid & ATTR_MODE) v_inode->i_mode = nm_visible_mode(r_inode->i_mode);
        if (attr->ia_valid & ATTR_UID)  v_inode->i_uid = r_inode->i_uid;
        if (attr->ia_valid & ATTR_GID)  v_inode->i_gid = r_inode->i_gid;
        nm_sync_inode_times(v_inode, r_inode);
    }
    return err;
}

static const char *nm_get_link(struct dentry *dentry, struct inode *inode, struct delayed_call *done)
{
    struct nm_inode_info *info = inode->i_private;
    struct inode *real_inode;
    if (unlikely(!info || !info->r_path.dentry)) return ERR_PTR(-ECHILD);

    real_inode = info->r_inode;
    if (unlikely(!real_inode || !real_inode->i_nlink)) return ERR_PTR(-EINVAL);
    if (real_inode->i_op->get_link)
        return real_inode->i_op->get_link(dentry ? info->r_path.dentry : NULL, real_inode, done);

    return ERR_PTR(-EINVAL);
}

/** Directory operations **/
static loff_t nm_dir_llseek(struct file *file, loff_t offset, int whence)
{
    return nm_dir_cursor_llseek(file, offset, whence, default_llseek);
}

static int nm_dir_iterate_dir(struct file *file, struct dir_context *ctx)
{
    struct nm_inode_info *info = READ_ONCE(file_inode(file)->i_private);
    struct nm_dir_cursor *cur = nm_dir_cursor_of(file);
    if (unlikely(!info)) return -ENODEV;
    struct file *real_file = cur ? cur->orig_priv : file->private_data;
    if (!cur && real_file && !info->opaque && (!info->node || !rcu_access_pointer(info->node->children))) {
        return nm_iterate_backing(file, real_file, ctx, real_file->f_op);
    }
    uid_t fsuid = current_fsuid().val;
    if (cur) {
        if (likely(!nm_is_uid_blocked(fsuid)))
            nm_emit_virtual_children(file, ctx, info->node, fsuid, false, cur->dedupe, cur);
        return 0;
    }
    return nm_iterate_view(file, ctx, real_file ? real_file->f_op : NULL, info->node, false, info->opaque,
                           fsuid, nm_is_uid_blocked(fsuid));
}

static struct dentry *nm_dir_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
    struct nm_inode_info *info = dir->i_private;
    struct nm_rule_info rule_info _uninitialized;
    struct inode *r_dir;
    struct nm_node *node;
    bool uid_blocked = false, found = false;

    if (unlikely(!info))
        goto negative_dentry;

    rcu_read_lock();
    node = nm_child_lookup(READ_ONCE(info->node), dentry->d_name.name, dentry->d_name.len);
    if (node) found = nm_resolve_rule_from_node(node, &rule_info, &uid_blocked);
    else if (info->opaque && unlikely(nm_uid_check_live()))
        uid_blocked = nm_check_uid_blocked_rcu(current_fsuid().val);
    rcu_read_unlock();
    if (found) return nm_materialize_rule(dir, dentry, &rule_info, flags);

    if (info->opaque && !uid_blocked) goto negative_dentry;

    if (!info->r_path.dentry)
        goto negative_dentry;
    if (!(r_dir = info->r_inode) || !r_dir->i_op || !r_dir->i_op->lookup) return ERR_PTR(-EOPNOTSUPP);
    {
        struct dentry *backing;

        if (IS_ERR((backing = nm_lookup_one_len_unlocked(dentry->d_name.name, info->r_path.dentry, dentry->d_name.len))))
            return backing;
        if (d_is_negative(backing)) {
            dput(backing);
            goto negative_dentry;
        }
        if (nm_inode_is_virtual(d_inode(backing))) {
            dput(backing);
            return ERR_PTR(-ELOOP);
        }
        rule_info = (struct nm_rule_info){
            .r_path = { .mnt = mntget(info->r_path.mnt), .dentry = backing },
            .v_ino = d_inode(backing)->i_ino,
            .key = (unsigned long)backing,
            .backing_child = true,
        };
        return nm_materialize_rule(dir, dentry, &rule_info, flags);
    }

negative_dentry:
    nm_hijack_dentry_ops(dir, dentry, true);
    d_drop(dentry);
    return NULL;
}

/** xattr proxying **/
struct nm_xattr_proxy {
    struct xattr_handler fake;
    const struct xattr_handler *orig;
};

static int nm_xattr_get(const struct xattr_handler *handler, struct dentry *dentry, struct inode *inode, const char *name, void *buffer, size_t size FLAGS_ARG)
{
    struct nm_xattr_proxy *proxy = container_of(handler, struct nm_xattr_proxy, fake);
    if (nm_inode_is_virtual(inode)) {
        struct nm_inode_info *info = inode->i_private;
        if (unlikely(!info || !info->r_path.dentry)) return -ENODATA;
        return __vfs_getxattr(info->r_path.dentry, info->r_inode, xattr_full_name(handler, name), buffer, size FLAGS_VAL);
    }

    return proxy->orig->get(proxy->orig, dentry, inode, name, buffer, size FLAGS_VAL);
}

#ifdef NM_HAS_XATTR__GET
static int nm_xattr__get(const struct xattr_handler *handler, struct dentry *dentry,
                         struct inode *inode, const char *name, void *buffer, size_t size)
{
    struct nm_xattr_proxy *proxy = container_of(handler, struct nm_xattr_proxy, fake);
    if (nm_inode_is_virtual(inode)) {
        struct nm_inode_info *info = inode->i_private;
        if (unlikely(!info || !info->r_path.dentry)) return -ENODATA;
        return __vfs_getxattr(info->r_path.dentry, info->r_inode, xattr_full_name(handler, name), buffer, size);
    }

    if (proxy->orig->__get)
        return proxy->orig->__get(proxy->orig, dentry, inode, name, buffer, size);
    return proxy->orig->get(proxy->orig, dentry, inode, name, buffer, size);
}
#endif

static int nm_xattr_set(const struct xattr_handler *handler, IDMAP_ARG struct dentry *dentry,
                        struct inode *inode, const char *name, const void *buffer, size_t size, int flags)
{
    struct nm_xattr_proxy *proxy = container_of(handler, struct nm_xattr_proxy, fake);
    if (nm_inode_is_virtual(inode)) {
        struct nm_inode_info *info = inode->i_private;
        const char *full_name;

        if (unlikely(!info || !info->r_path.dentry)) return -ENODATA;
        if (sb_rdonly(info->r_inode->i_sb)) return -EROFS;
        full_name = xattr_full_name(handler, name);
        if (buffer)
            return vfs_setxattr(IDMAP_PATH(info->r_path) info->r_path.dentry, full_name, buffer, size, flags);
        return vfs_removexattr(IDMAP_PATH(info->r_path) info->r_path.dentry, full_name);
    }
    return proxy->orig->set(proxy->orig, IDMAP_CALL dentry, inode, name, buffer, size, flags);
}

/** Superblock hooks **/
static int nm_shutdown_sync_fs(struct super_block *sb, int wait)
{
    struct nm_sop *nm_sop = nm_get_nm_sop(smp_load_acquire(&sb->s_op));
    if (current->pid == 1) nm_shutdown_release();
    if (nm_sop && nm_sop->orig_sop && nm_sop->orig_sop->sync_fs)
        return nm_sop->orig_sop->sync_fs(sb, wait);
    return 0;
}

static int nm_encode_fh(struct inode *inode, __u32 *fh, int *max_len, struct inode *parent)
{
    struct nm_sop *nm_sop;
    if (nm_inode_is_virtual(inode)) return -ESTALE;
    nm_sop = nm_get_nm_sop(smp_load_acquire(&inode->i_sb->s_op));
    if (!nm_sop || !nm_sop->orig_export_op || !nm_sop->orig_export_op->encode_fh)
        return -EOPNOTSUPP;
    return nm_sop->orig_export_op->encode_fh(inode, fh, max_len, parent);
}

/** Dentry revalidation **/
static int nm_d_revalidate_wrapper(struct dentry *dentry, unsigned int flags) {
    return nm_d_revalidate_common(d_inode(READ_ONCE(dentry->d_parent)), &dentry->d_name, dentry, flags);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 14, 0)
    #define nm_d_revalidate_fn nm_d_revalidate_common
#else
    #define nm_d_revalidate_fn nm_d_revalidate_wrapper
#endif

static const struct dentry_operations nm_dops = {
    .d_revalidate = nm_d_revalidate_fn,
    .d_weak_revalidate = nm_d_revalidate_wrapper,
};

/** Ops tables **/
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
static const struct file_operations nm_file_fops_mmap_prepare = {
    .owner = THIS_MODULE,
    .llseek = nm_llseek,
    .open = nm_open,
    .release = nm_release,
    .read_iter = nm_read_iter,
    .write_iter = nm_write_iter,
    .mmap_prepare = generic_file_mmap_prepare,
    .unlocked_ioctl = nm_unlocked_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = nm_compat_ioctl,
#endif
    .splice_read = nm_splice_read,
    .splice_write = nm_splice_write,
    .fsync = nm_fsync,
};
#endif

static const struct file_operations nm_file_fops = {
    .owner = THIS_MODULE,
    .llseek = nm_llseek,
    .open = nm_open,
    .release = nm_release,
    .read_iter = nm_read_iter,
    .write_iter = nm_write_iter,
    .mmap = generic_file_mmap,
    .unlocked_ioctl = nm_unlocked_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = nm_compat_ioctl,
#endif
    .splice_read = nm_splice_read,
    .splice_write = nm_splice_write,
    .fsync = nm_fsync,
};

static const struct inode_operations nm_file_iops = {
    .getattr = nm_getattr,
#if defined(CONFIG_FS_POSIX_ACL) && LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
    .get_inode_acl = nm_get_inode_acl,
#elif defined(CONFIG_FS_POSIX_ACL)
    .get_acl = nm_get_inode_acl,
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 13, 0)
    .fileattr_get = nm_fileattr_get,
#endif
    .setattr = nm_setattr,
    .listxattr = nm_listxattr,
    .get_link = nm_get_link,
};

static const struct file_operations nm_dir_fops = {
    .owner = THIS_MODULE,
    .open = nm_open,
    .release = nm_release,
    .llseek = nm_dir_llseek,
    .read = generic_read_dir,
    .iterate_shared = nm_dir_iterate_dir,
#if defined(NM_HAS_ITERATE)
    .iterate = nm_dir_iterate_dir,
#endif
};

static const struct inode_operations nm_dir_iops = {
    .lookup = nm_dir_lookup,
    .getattr = nm_getattr,
#if defined(CONFIG_FS_POSIX_ACL) && LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
    .get_inode_acl = nm_get_inode_acl,
#elif defined(CONFIG_FS_POSIX_ACL)
    .get_acl = nm_get_inode_acl,
#endif
    .setattr = nm_setattr,
    .listxattr = nm_listxattr,
};

/* --- Hijacking Management --- */

static void nm_install_export_hook(struct nm_sop *nm_sop)
{
    struct super_block *sb = nm_sop->sb;
    if (!sb->s_export_op || !sb->s_export_op->encode_fh || nm_sop->orig_export_op) return;
    nm_sop->orig_export_op = sb->s_export_op;
    nm_sop->fake_export_op = *sb->s_export_op;
    nm_sop->fake_export_op.encode_fh = nm_encode_fh;
    smp_store_release(&sb->s_export_op, &nm_sop->fake_export_op);
    nm_debug("export_ops hijacked for dev: 0x%x\n", sb->s_dev);
}

static int nm_hijack_superblock(struct super_block *sb, bool with_xattr)
{
    struct nm_sop *nm_sop = nm_get_nm_sop(smp_load_acquire(&sb->s_op));
    lockdep_assert_held(&nm_mutex);

    if (!nm_sop) {
        if (!with_xattr && (sb_rdonly(sb) || nm_is_pseudo_fs(sb))) return 0;
        bool kernfs = with_xattr && nm_is_kernfs(sb);
        if (kernfs) {
            list_for_each_entry(nm_sop, &nm_sb_list, list)
                if (nm_sop->sb == sb) return 0;
        }
        if (!(nm_sop = kzalloc(sizeof(*nm_sop), GFP_KERNEL))) return -ENOMEM;
        nm_sop->orig_sop = sb->s_op;
        nm_sop->sb = sb;
        if (!kernfs) {
            nm_sop->fake_sop = *sb->s_op;
            nm_sop->fake_sop.put_super = nm_hijacked_put_super;
            if (with_xattr) {
                nm_sop->fake_sop.drop_inode = nm_hijacked_drop_inode;
                nm_sop->fake_sop.evict_inode = nm_hijacked_evict_inode;
            }
            if (!sb_rdonly(sb) && !nm_is_pseudo_fs(sb))
                nm_sop->fake_sop.sync_fs = nm_shutdown_sync_fs;
            smp_store_release(&sb->s_op, &nm_sop->fake_sop);
            if (with_xattr) nm_install_export_hook(nm_sop);
        }
        list_add_tail_rcu(&nm_sop->list, &nm_sb_list);
        nm_debug("Superblock successfully hijacked for dev: 0x%x\n", sb->s_dev);
    } else if (!with_xattr || nm_sop->fake_xattr) {
        return 0;
    } else {
        WRITE_ONCE(nm_sop->fake_sop.drop_inode, nm_hijacked_drop_inode);
        WRITE_ONCE(nm_sop->fake_sop.evict_inode, nm_hijacked_evict_inode);
        nm_install_export_hook(nm_sop);
    }

    if (with_xattr && sb->s_xattr) {
        const struct xattr_handler **new_array;
        struct nm_xattr_proxy *proxies;
        int count = 0;

        while (sb->s_xattr[count]) count++;
        if (!(new_array = kmalloc((count + 1) * sizeof(void *) + (count * sizeof(*proxies)), GFP_KERNEL))) return -ENOMEM;
        proxies = (void *)(new_array + count + 1);
        new_array[count] = NULL;
        for (int i = 0; i < count; i++) {
            proxies[i].orig = sb->s_xattr[i];
            proxies[i].fake = *sb->s_xattr[i];
            if (proxies[i].fake.get) proxies[i].fake.get = nm_xattr_get;
#ifdef NM_HAS_XATTR__GET
            if (proxies[i].fake.__get) proxies[i].fake.__get = nm_xattr__get;
#endif
            if (proxies[i].fake.set) proxies[i].fake.set = nm_xattr_set;
            new_array[i] = &proxies[i].fake;
        }
        nm_sop->orig_xattr = (const struct xattr_handler **)sb->s_xattr;
        nm_sop->fake_xattr = new_array;
        smp_store_release((const struct xattr_handler ***)&sb->s_xattr, new_array);
        nm_debug("xattr handlers successfully hijacked for dev: 0x%x\n", sb->s_dev);
    }

    return 0;
}

static inline int nm_hijack_dir_ops(struct nm_node *node, struct inode *inode)
{
    const struct inode_operations *iop = smp_load_acquire(&inode->i_op);
    const struct file_operations *fop = smp_load_acquire(&inode->i_fop);
    struct nm_dir_ops *ops = nm_get_nm_iop(iop);
    int err;

    if (!ops) ops = nm_get_nm_fop(fop);
    if (ops) {
        struct nm_node *old = rcu_dereference_protected(ops->node, lockdep_is_held(&nm_mutex));
        if (old == node) return 0;
        if (old && !rcu_access_pointer(old->children) && !rcu_access_pointer(old->rules)) {
            atomic_inc(&node->refs);
            old = xchg(&ops->node, node);
            nm_node_put(old);
            return 0;
        }
        return -EBUSY;
    }
    bool iterate = fop && (fop->iterate_shared
#if defined(NM_HAS_ITERATE)
        || fop->iterate
#endif
    );

    if (!iop && !iterate) return -EOPNOTSUPP;
    if (!(ops = kmalloc(sizeof(*ops), GFP_KERNEL))) return -ENOMEM;
    if ((err = nm_hijack_superblock(inode->i_sb, true))) {
        kfree(ops);
        return err;
    }

    ops->orig_iop = iop;
    ops->orig_fop = fop;
    ops->orig_dops = NULL;
    ops->node = node;
    ops->sb_pseudo = nm_is_pseudo_fs(inode->i_sb);
    if (iop) {
        ops->fake_iop = *iop;
        ops->fake_iop.lookup = nm_hijacked_lookup;
        ops->fake_iop.unlink = nm_hijacked_unlink;
        ops->fake_iop.rename = nm_hijacked_rename;
        ops->fake_iop.rmdir  = nm_hijacked_rmdir;
        if (iop->link) ops->fake_iop.link = nm_hijacked_link;
    }
    if (fop) {
        ops->fake_fop = *fop;
        ops->fake_fop.owner = THIS_MODULE;
        ops->fake_fop.release = nm_hijacked_dir_release;
        if (iterate && fop->llseek) ops->fake_fop.llseek = nm_hijacked_dir_llseek;
        if (fop->iterate_shared) ops->fake_fop.iterate_shared = nm_hijacked_iterate_dir;
#if defined(NM_HAS_ITERATE)
        if (fop->iterate) ops->fake_fop.iterate = nm_hijacked_iterate_dir;
#endif
    }
    atomic_inc(&node->refs);
    if (iop) smp_store_release(&inode->i_op, &ops->fake_iop);
    if (fop) smp_store_release(&inode->i_fop, &ops->fake_fop);

    nm_debug("Successfully hijacked VFS ops for parent dir (ino: %lu)\n", (unsigned long)inode->i_ino);
    return 0;
}

#define DCACHE_OPS (DCACHE_OP_HASH | DCACHE_OP_COMPARE | DCACHE_OP_DELETE | DCACHE_OP_PRUNE | DCACHE_OP_REAL)

static void nm_hijack_dentry_ops(struct inode *dir, struct dentry *dentry, bool injected)
{
    const struct dentry_operations *orig, *current_orig;
    struct nm_dir_ops *iop;
    typeof(dentry->d_flags) new_flags;

    if (unlikely(!dentry || !dir)) return;
    if (likely(READ_ONCE(dentry->d_op) == &nm_dops)) return;
    iop = nm_get_nm_iop(smp_load_acquire(&dir->i_op));
    orig = READ_ONCE(dentry->d_op);
    if (unlikely(!injected && !iop && orig) || nm_is_our_dops(iop, orig)) return;

    spin_lock(&dentry->d_lock);
    orig = dentry->d_op;
    if (nm_is_our_dops(iop, orig)) {
        spin_unlock(&dentry->d_lock);
        return;
    }

    if (injected || !orig) {
        new_flags = dentry->d_flags & ~DCACHE_OPS;
        new_flags |= (DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE);
        dentry->d_op = &nm_dops;
        smp_store_release(&dentry->d_flags, new_flags);
    } else if (iop) {
        if (unlikely((current_orig = smp_load_acquire(&iop->orig_dops)) != orig)) {
            if (!current_orig && cmpxchg(&iop->orig_dops, NULL, NM_DOP_INITIALIZING) == NULL) {
                iop->fake_dops = *orig;
                iop->fake_dops.d_revalidate = nm_d_revalidate_fn;
                smp_store_release(&iop->orig_dops, orig);
            } else {
                while (smp_load_acquire(&iop->orig_dops) == NM_DOP_INITIALIZING) cpu_relax();
            }
        }
        new_flags = dentry->d_flags | DCACHE_OP_REVALIDATE;
        dentry->d_op = &iop->fake_dops;
        smp_store_release(&dentry->d_flags, new_flags);
    }

    spin_unlock(&dentry->d_lock);
}

static void nm_clear_dops_sb(struct super_block *sb)
{
    struct inode *inode;
    struct dentry *dentry;
    spin_lock(&sb->s_inode_list_lock);
    list_for_each_entry(inode, &sb->s_inodes, i_sb_list) {
        bool is_virtual = nm_inode_is_virtual(inode);
        spin_lock(&inode->i_lock);
        for_each_alias(dentry, inode) {
            const struct dentry_operations *dop, *orig = NULL;
            spin_lock(&dentry->d_lock);
            dop = dentry->d_op;
            if (dop && dop->d_revalidate == nm_d_revalidate_fn) {
                if (dop != &nm_dops)
                    orig = nm_get_orig_dops(container_of(dop, struct nm_dir_ops, fake_dops));
                if (orig) {
                    dentry->d_op = orig;
                    if (!orig->d_revalidate)
                        dentry->d_flags &= ~DCACHE_OP_REVALIDATE;
                } else {
                    dentry->d_op = NULL;
                    dentry->d_flags &= ~(DCACHE_OP_REVALIDATE | DCACHE_OP_WEAK_REVALIDATE |
                                         DCACHE_OPS | DCACHE_DONTCACHE);
                }
            }
            spin_unlock(&dentry->d_lock);

            if (is_virtual)
                d_drop(dentry);
        }
        spin_unlock(&inode->i_lock);
    }
    spin_unlock(&sb->s_inode_list_lock);
}

static void nm_sop_rcu_free(struct rcu_head *head)
{
    struct nm_sop *nm_sop = container_of(head, struct nm_sop, rcu);
    kfree(nm_sop->fake_xattr);
    kfree(nm_sop);
}

static void nm_unhook_superblock_locked(struct nm_sop *nm_sop)
{
    struct super_block *sb = nm_sop->sb;

    if (READ_ONCE(sb->s_op) == &nm_sop->fake_sop)
        smp_store_release(&sb->s_op, nm_sop->orig_sop);
    if (nm_sop->orig_export_op && READ_ONCE(sb->s_export_op) == &nm_sop->fake_export_op)
        smp_store_release(&sb->s_export_op, nm_sop->orig_export_op);
    if (nm_sop->fake_xattr && READ_ONCE(sb->s_xattr) == nm_sop->fake_xattr)
        smp_store_release((const struct xattr_handler ***)&sb->s_xattr, nm_sop->orig_xattr);
    list_del_rcu(&nm_sop->list);
    call_rcu(&nm_sop->rcu, nm_sop_rcu_free);
}

static void nm_restore_superblocks(void)
{
    struct nm_sop *nm_sop, *tmp;
    struct inode *inode;
    list_for_each_entry_safe(nm_sop, tmp, &nm_sb_list, list) {
        struct super_block *sb = nm_sop->sb;

        nm_clear_dops_sb(sb);
        shrink_dcache_sb(sb);
        spin_lock(&sb->s_inode_list_lock);
        list_for_each_entry(inode, &sb->s_inodes, i_sb_list)
            nm_destroy_hijacked_inode(inode);
        spin_unlock(&sb->s_inode_list_lock);
        nm_unhook_superblock_locked(nm_sop);
        nm_debug("Successfully cured superblock for dev: 0x%x\n", sb->s_dev);
    }
}

/*** Module Management ***/

/** Allocations **/
static struct nm_child_array *nm_alloc_child_array(int count)
{
    u16 slots = nm_child_slots_for(count);
    size_t sz = ALIGN(sizeof(struct nm_child_array) + slots * sizeof(u32), 8) + count * sizeof(struct nm_child);
    struct nm_child_array *array = kmalloc(sz, GFP_KERNEL);
    if (array) {
        array->count = count;
        array->bucket_slots = slots;
    }
    return array;
}

static struct nm_rule_array *nm_alloc_rule_array(int count)
{
    struct nm_rule_array *arr = kmalloc(sizeof(struct nm_rule_array) + count * sizeof(struct nm_rule), GFP_KERNEL);
    if (arr) arr->count = count;
    return arr;
}

static struct nm_node *nm_alloc_node(const char *path, u16 len, u32 hash)
{
    struct nm_node *node = kzalloc(sizeof(*node) + len + 1, GFP_KERNEL);
    if (!node) return ERR_PTR(-ENOMEM);

    atomic_set(&node->refs, 1);
    memcpy(node->path, path, len);
    node->path_len = len;
    node->path_hash = hash;
    node->v_ino = hash;
    return node;
}

/** Child array operations **/
static void nm_rebuild_children(struct nm_child_array *array, struct nm_child_array *old, struct nm_child extra, int skip)
{
    int count = old ? old->count : 0;
    struct nm_child *entries = nm_entries(array);
    u16 b;

    if (!array->bucket_slots) {
        int at = 0;
        for (int i = 0; i < count; i++)
            if (i != skip) entries[at++] = nm_entries(old)[i];
        if (extra.node) entries[at] = extra;
        return;
    }

    memset(array->starts, 0, array->bucket_slots * sizeof(u32));
    for (int i = 0; i < count; i++)
        if (i != skip) array->starts[nm_child_bucket(array, nm_entries(old)[i].hash)]++;
    if (extra.node) array->starts[nm_child_bucket(array, extra.hash)]++;

    for (b = 1; b < array->bucket_slots; b++)
        array->starts[b] += array->starts[b - 1];

    for (int i = count - 1; i >= 0; i--) {
        if (i == skip) continue;
        struct nm_child *child = &nm_entries(old)[i];
        entries[--array->starts[nm_child_bucket(array, child->hash)]] = *child;
    }
    if (extra.node)
        entries[--array->starts[nm_child_bucket(array, extra.hash)]] = extra;
}

static bool nm_rules_need_readdir(struct nm_node *node, struct nm_rule_array *rules)
{
    if (!rules) return false;
    for (int i = 0; i < rules->count; i++)
        if (nm_rule_needs_readdir(node, &rules->rules[i])) return true;
    return false;
}

static inline bool nm_node_needs_proxy_f(struct nm_node *node, struct nm_rule_array *rules, u8 flags)
{
    bool known;
    if (!rules) return false;
    known = (flags & NM_NODE_STOCK_ABSENT) || nm_stock_dirent_matches_f(node, flags);
    for (int i = 0; i < rules->count; i++) {
        struct nm_rule *r = &rules->rules[i];
        if (r->flags & NM_FLAG_WHITEOUT) {
            if (!(flags & NM_NODE_STOCK_ABSENT)) return true;
            continue;
        }
        if ((r->flags & NM_FLAG_IS_DIR) && !known) return true;
        if (r->r_path.dentry) {
            struct inode *inode = d_backing_inode(r->r_path.dentry);
            if (inode && !S_ISREG(inode->i_mode) && !known) return true;
            if (!known && nm_rule_needs_readdir_f(node, r, flags)) return true;
        }
    }
    return false;
}

static inline bool nm_node_needs_proxy(struct nm_node *node, struct nm_rule_array *rules)
{
    return nm_node_needs_proxy_f(node, rules, node->flags);
}

static bool nm_cand_needs_proxy(struct nm_node *cand, struct nm_node *changed,
                                struct nm_rule_array *changed_rules, u8 changed_flags)
{
    if (cand == changed)
        return nm_node_needs_proxy_f(cand, changed_rules, changed_flags);
    return nm_node_needs_proxy_f(cand,
        rcu_dereference_protected(cand->rules, lockdep_is_held(&nm_mutex)), cand->flags);
}

static struct nm_proxy_index *nm_build_proxy_index(struct nm_child_array *children,
                                                   struct nm_node *changed, struct nm_rule_array *changed_rules,
                                                   u8 changed_flags)
{
    struct nm_proxy_index *idx = NULL;
    struct nm_child *ents;
    int cap = 0, n = 0, i;

    if (!children) return NULL;
    ents = nm_entries(children);
    for (i = 0; i < children->count; i++) {
        if (!nm_cand_needs_proxy(ents[i].node, changed, changed_rules, changed_flags)) continue;
        if (n == cap) {
            struct nm_proxy_index *grown;

            cap = cap ? cap * 2 : min(children->count, 16);
            grown = krealloc(idx, struct_size(idx, entries, cap), GFP_KERNEL);
            if (!grown) {
                kfree(idx);
                return NULL;
            }
            idx = grown;
            if (n == 0) idx->bloom[0] = idx->bloom[1] = 0;
        }
        idx->entries[n].node = ents[i].node;
        idx->entries[n].hash = ents[i].hash;
        n++;
        idx->bloom[0] |= 1ull << (ents[i].hash & 63);
        idx->bloom[1] |= 1ull << ((ents[i].hash >> 6) & 63);
    }
    if (!n) {
        kfree(idx);
        return NULL;
    }
    idx->count = n;
    return idx;
}

static struct nm_proxy_index *nm_copy_proxy_index(struct nm_proxy_index *old, struct nm_node *node, u32 hash, bool add)
{
    struct nm_proxy_index *idx;
    int count = old->count, n = 0, i;
    bool found = false;

    for (i = 0; i < count; i++) {
        if (old->entries[i].node == node) {
            found = true;
            break;
        }
    }
    if (add == found) return NULL;
    count += add ? 1 : -1;
    if (!count) return NULL;
    if (!(idx = kmalloc(struct_size(idx, entries, count), GFP_KERNEL))) return NULL;
    if (add) {
        memcpy(idx->entries, old->entries, old->count * sizeof(idx->entries[0]));
        idx->entries[old->count].node = node;
        idx->entries[old->count].hash = hash;
        n = old->count + 1;
        idx->bloom[0] = old->bloom[0] | (1ull << (hash & 63));
        idx->bloom[1] = old->bloom[1] | (1ull << ((hash >> 6) & 63));
    } else {
        idx->bloom[0] = idx->bloom[1] = 0;
        for (i = 0; i < old->count; i++) {
            if (old->entries[i].node == node) continue;
            idx->entries[n] = old->entries[i];
            idx->bloom[0] |= 1ull << (old->entries[i].hash & 63);
            idx->bloom[1] |= 1ull << ((old->entries[i].hash >> 6) & 63);
            n++;
        }
    }
    idx->count = n;
    return idx;
}

static void nm_publish_proxy_index_locked(struct nm_node *dir, struct nm_proxy_index *idx)
{
    struct nm_proxy_index *old = rcu_dereference_protected(dir->proxy, lockdep_is_held(&nm_mutex));

    rcu_assign_pointer(dir->proxy, idx);
    if (old) kfree_rcu(old, rcu);
}

static void nm_put_pinned_path_locked(struct nm_node *node)
{
    if (node->pinned_path.dentry) {
        struct path pinned = node->pinned_path;
        node->pinned_path = (struct path){ .mnt = NULL, .dentry = NULL };
        path_put(&pinned);
    }
}

static void nm_publish_child_view_locked(struct nm_node *node, struct nm_child_array *children)
{
    struct nm_child_array *old = rcu_dereference_protected(node->children, lockdep_is_held(&nm_mutex));

    if (children) {
        struct nm_child *ents = nm_entries(children);
        int i;

        children->bloom[0] = 0;
        children->bloom[1] = 0;
        for (i = 0; i < children->count; i++) {
            children->bloom[0] |= 1ull << (ents[i].hash & 63);
            children->bloom[1] |= 1ull << ((ents[i].hash >> 6) & 63);
        }
    }
    rcu_assign_pointer(node->children, children);
    if (!children) {
        WRITE_ONCE(node->readdir_count, 0);
        WRITE_ONCE(node->needs_proxy_count, 0);
        nm_publish_proxy_index_locked(node, NULL);
        nm_put_pinned_path_locked(node);
    }
    if (old) kfree_rcu(old, rcu);
}

static int nm_inject_child_locked(struct nm_node *parent, struct nm_node *child_node, const char *name, size_t name_len)
{
    struct nm_child_array *array, *old = rcu_dereference_protected(parent->children, lockdep_is_held(&nm_mutex));
    int count = old ? old->count : 0;

    if (unlikely(!name_len || name_len > NAME_MAX)) return -EINVAL;
    if (nm_find_child(parent, name, name_len)) return -EEXIST;
    child_node->name_len = name_len;
    struct nm_child child = { .node = child_node, .hash = nm_name_hash(name, name_len) };
    child_node->name_hash = (u16)child.hash;

    if (!(array = nm_alloc_child_array(count + 1))) return -ENOMEM;
    if (old && old->bucket_slots && array->bucket_slots == old->bucket_slots) {
        u32 bucket = nm_child_bucket(array, child.hash), pos = old->starts[bucket + 1];
        u16 i;
        for (i = 0; i <= bucket; i++) array->starts[i] = old->starts[i];
        for (; i < array->bucket_slots; i++) array->starts[i] = old->starts[i] + 1;
        memcpy(nm_entries(array), nm_entries(old), pos * sizeof(struct nm_child));
        nm_entries(array)[pos] = child;
        memcpy(nm_entries(array) + pos + 1, nm_entries(old) + pos, (count - pos) * sizeof(struct nm_child));
    } else nm_rebuild_children(array, old, child, -1);

    WRITE_ONCE(child_node->parent, parent);
    atomic_inc(&parent->refs);
    if (nm_rules_need_readdir(child_node, rcu_dereference_protected(child_node->rules, lockdep_is_held(&nm_mutex))))
        WRITE_ONCE(parent->readdir_count, parent->readdir_count + 1);
    if (nm_node_needs_proxy(child_node, rcu_dereference_protected(child_node->rules, lockdep_is_held(&nm_mutex)))) {
        struct nm_proxy_index *old_idx = rcu_dereference_protected(parent->proxy, lockdep_is_held(&nm_mutex));
        struct nm_proxy_index *idx = old_idx ? nm_copy_proxy_index(old_idx, child_node, child.hash, true)
                                             : nm_build_proxy_index(array, NULL, NULL, 0);

        WRITE_ONCE(parent->needs_proxy_count, parent->needs_proxy_count + 1);
        nm_publish_proxy_index_locked(parent, idx);
    }
    nm_publish_child_view_locked(parent, array);
    return 0;
}

static struct nm_node *nm_delete_child_locked(struct nm_node *node, bool clear)
{
    struct nm_node *parent = node->parent;
    struct nm_child_array *old, *array = NULL;

    if (!parent) return NULL;
    if (!(old = rcu_dereference_protected(parent->children, lockdep_is_held(&nm_mutex)))) return parent;
    if (!clear) {
        u32 bucket = 0;
        int pos = 0, end = old->count;
        if (old->bucket_slots) {
            bucket = nm_child_bucket(old, node->name_hash);
            pos = old->starts[bucket];
            end = old->starts[bucket + 1];
        }
        for (; pos < end && nm_entries(old)[pos].node != node; pos++) {}
        if (pos == end) return parent;
        if (old->count > 1) {
            int new_count = old->count - 1;
            if (!(array = nm_alloc_child_array(new_count))) return ERR_PTR(-ENOMEM);
            if (array->bucket_slots && array->bucket_slots == old->bucket_slots) {
                u16 i;
                for (i = 0; i <= bucket; i++) array->starts[i] = old->starts[i];
                for (; i < array->bucket_slots; i++) array->starts[i] = old->starts[i] - 1;
                memcpy(nm_entries(array), nm_entries(old), pos * sizeof(struct nm_child));
                memcpy(nm_entries(array) + pos, nm_entries(old) + pos + 1, (new_count - pos) * sizeof(struct nm_child));
            } else nm_rebuild_children(array, old, (struct nm_child){0}, pos);
        }
    }
    {
        bool node_proxy = nm_node_needs_proxy(node, rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex)));

        nm_publish_child_view_locked(parent, array);
        if (node_proxy && array) {
            struct nm_proxy_index *old_idx = rcu_dereference_protected(parent->proxy, lockdep_is_held(&nm_mutex));

            nm_publish_proxy_index_locked(parent, old_idx ? nm_copy_proxy_index(old_idx, node, 0, false)
                                                          : nm_build_proxy_index(array, NULL, NULL, 0));
        }
        if (array && nm_rules_need_readdir(node, rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex))))
            WRITE_ONCE(parent->readdir_count, parent->readdir_count - 1);
        if (array && node_proxy)
            WRITE_ONCE(parent->needs_proxy_count, parent->needs_proxy_count - 1);
    }
    return parent;
}

/** Node / Rules array management **/

static struct nm_node *nm_find_node(const char *path, u16 len, u32 hash)
{
    struct nm_node *node;
    hash_for_each_possible(nm_nodes_ht, node, ht_node, hash) {
        if (node->path_hash == hash && node->path_len == len && !memcmp(node->path, path, len)) return node;
    }
    return NULL;
}

static void nm_resolve_anchor_locked(struct nm_node *node)
{
    struct path anchor;
    struct inode *inode;

    if (kern_path(node->path, LOOKUP_FOLLOW, &anchor)) return;
    inode = d_backing_inode(anchor.dentry);
    if (!S_ISDIR(inode->i_mode)) {
        path_put(&anchor);
        return;
    }

    node->v_ino = inode->i_ino;
    if (!nm_inode_is_virtual(inode)) node->flags |= NM_NODE_HAS_ANCHOR;
    d_drop(anchor.dentry);
    path_put(&anchor);
}

static struct nm_rule_array nm_virtual_parent_rules = {
    .count = 1,
    .rules = { { .flags = NM_FLAG_IS_DIR | NM_FLAG_VIRTUAL_DIR } },
};

static void nm_publish_rules_locked(struct nm_node *node, struct nm_rule_array *array, struct nm_rule_array *old)
{
    struct nm_node *parent = node->parent;
    bool before = nm_rules_need_readdir(node, old);
    bool after = nm_rules_need_readdir(node, array);
    bool proxy_before = nm_node_needs_proxy(node, old);
    bool proxy_after;
    u8 new_flags = node->flags;

    if (!array)
        new_flags &= ~(NM_NODE_STOCK_EXISTS | NM_NODE_STOCK_ABSENT | NM_NODE_STOCK_SAME_TYPE | NM_NODE_NATIVE_FILE);

    if ((new_flags & NM_NODE_STOCK_EXISTS) && array) {
        bool same = true;
        for (int i = 0; i < array->count; i++) {
            struct nm_rule *r = &array->rules[i];
            u8 want;
            if (r->flags & NM_FLAG_WHITEOUT) continue;
            want = (r->flags & NM_FLAG_VIRTUAL_DIR) ? DT_DIR : r->d_type;
            if (want != node->stock_dtype) { same = false; break; }
        }
        if (same) new_flags |= NM_NODE_STOCK_SAME_TYPE;
        else new_flags &= ~NM_NODE_STOCK_SAME_TYPE;
    }
    if (new_flags & NM_NODE_NATIVE_FILE) {
        bool nativable = array && !array->rules[0].flags && array->rules[0].r_path.dentry;
        if (nativable) {
            struct inode *bi = d_backing_inode(array->rules[0].r_path.dentry);
            nativable = bi && S_ISREG(bi->i_mode);
        }
        if (!nativable) new_flags &= ~NM_NODE_NATIVE_FILE;
    }
    proxy_after = nm_node_needs_proxy_f(node, array, new_flags);

    if (parent && !proxy_before && proxy_after) {
        struct nm_child_array *ch = rcu_dereference_protected(parent->children, lockdep_is_held(&nm_mutex));
        struct nm_proxy_index *old_idx = rcu_dereference_protected(parent->proxy, lockdep_is_held(&nm_mutex));

        nm_publish_proxy_index_locked(parent, old_idx ? nm_copy_proxy_index(old_idx, node,
            nm_name_hash(nm_node_name(node), node->name_len), true)
            : nm_build_proxy_index(ch, node, array, new_flags));
    }
    node->flags = new_flags;
    if (parent && !before && after) WRITE_ONCE(parent->readdir_count, parent->readdir_count + 1);
    if (parent && !proxy_before && proxy_after) WRITE_ONCE(parent->needs_proxy_count, parent->needs_proxy_count + 1);
    rcu_assign_pointer(node->rules, array);
    if (parent && before && !after) WRITE_ONCE(parent->readdir_count, parent->readdir_count - 1);
    if (parent && proxy_before && !proxy_after) {
        struct nm_child_array *ch = rcu_dereference_protected(parent->children, lockdep_is_held(&nm_mutex));
        struct nm_proxy_index *old_idx = rcu_dereference_protected(parent->proxy, lockdep_is_held(&nm_mutex));

        WRITE_ONCE(parent->needs_proxy_count, parent->needs_proxy_count - 1);
        nm_publish_proxy_index_locked(parent, old_idx ? nm_copy_proxy_index(old_idx, node, 0, false)
                                                      : nm_build_proxy_index(ch, NULL, NULL, 0));
    }
    if (old && old != &nm_virtual_parent_rules) nm_retire_array_locked(old);
}

static void nm_retire_array_locked(struct nm_rule_array *arr)
{
    arr->next = nm_retired_arrays;
    nm_retired_arrays = arr;
    schedule_work(&nm_reclaim_work);
}

static void nm_retire_node_locked(struct nm_node *node)
{
    struct nm_rule_array *array = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex));

    nm_publish_proxy_index_locked(node, NULL);
    nm_put_pinned_path_locked(node);
    RCU_INIT_POINTER(node->rules, NULL);
    node->next = nm_retired_nodes;
    nm_retired_nodes = node;
    if (array && array != &nm_virtual_parent_rules) nm_retire_array_locked(array);
    else schedule_work(&nm_reclaim_work);
}

static int nm_unlink_branch_locked(struct nm_node *node, bool keep_anchor)
{
    struct nm_node *top = node, *parent;
    while ((parent = top->parent)) {
        struct nm_child_array *ch = rcu_dereference_protected(parent->children, lockdep_is_held(&nm_mutex));
        struct nm_rule_array *rules = rcu_dereference_protected(parent->rules, lockdep_is_held(&nm_mutex));
        if (!ch || ch->count != 1) break;
        if (rules) {
            int i;
            for (i = 0; i < rules->count; i++)
                if (!(rules->rules[i].flags & NM_FLAG_VIRTUAL_DIR)) break;
            if (i < rules->count) break;
        }
        top = parent;
    }
    parent = nm_delete_child_locked(top, false);
    if (IS_ERR(parent)) return PTR_ERR(parent);
    for (;;) {
        parent = node->parent;
        if (node != top) nm_publish_child_view_locked(parent, NULL);
        if (keep_anchor) {
            WRITE_ONCE(node->parent, NULL);
            nm_node_put(parent);
            keep_anchor = false;
        } else {
            hash_del(&node->ht_node);
            nm_retire_node_locked(node);
        }
        if (node == top) break;
        node = parent;
     }
    return 0;
}

static void nm_drop_child_dentry(struct dentry *dir, const char *name, size_t len)
{
    struct dentry *d = nm_hash_and_lookup(dir, &(struct qstr)QSTR_INIT(name, len));
    if (d) { d_drop(d); dput(d); }
}

static int nm_open_native_dir(const char *path, struct path *out)
{
    int err = kern_path(path, LOOKUP_FOLLOW, out);
    if (err) return err;
    struct inode *inode = d_backing_inode(out->dentry);
    if (inode && !nm_inode_is_virtual(inode) && S_ISDIR(inode->i_mode))
        return 0;
    path_put(out);
    return -ENOTDIR;
}

static int nm_revert_to_anchor_locked(struct nm_node *node, struct nm_rule_array *old)
{
    struct nm_child_array *ch;
    struct path anchor;
    int err;

    RCU_INIT_POINTER(node->rules, NULL);
    err = nm_open_native_dir(node->path, &anchor);
    rcu_assign_pointer(node->rules, old);
    if (err) return err;
    err = nm_hijack_dir_ops(node, d_backing_inode(anchor.dentry));
    if (!err) err = nm_unlink_branch_locked(node, true);
    if (err) {
        d_drop(anchor.dentry);
        path_put(&anchor);
        return err;
    }
    nm_publish_rules_locked(node, NULL, old);
    nm_put_pinned_path_locked(node);
    node->pinned_path = anchor;
    ch = rcu_dereference_protected(node->children, lockdep_is_held(&nm_mutex));
    for (int i = 0; i < ch->count; i++) {
        struct nm_node *child = nm_entries(ch)[i].node;
        nm_drop_child_dentry(anchor.dentry, nm_node_name(child), child->name_len);
    }
    return 0;
}

static void nm_rule_array_free(struct nm_rule_array *arr)
{
    for (int i = 0; i < arr->count; i++) {
        if (arr->rules[i].r_path.dentry) path_put(&arr->rules[i].r_path);
    }
    kfree(arr);
}

static void nm_reclaim(struct work_struct *work)
{
    struct nm_rule_array *arrays;
    struct nm_node *nodes;
    mutex_lock(&nm_mutex);
    arrays = nm_retired_arrays;
    nodes = nm_retired_nodes;
    nm_retired_arrays = NULL;
    nm_retired_nodes = NULL;
    mutex_unlock(&nm_mutex);
    if (!arrays && !nodes) return;

    synchronize_rcu();
    while (arrays) {
        struct nm_rule_array *arr = arrays;
        arrays = arr->next;
        nm_rule_array_free(arr);
    }
    while (nodes) {
        struct nm_node *node = nodes;
        nodes = node->next;
        nm_node_put(node);
    }
}

static void nm_shutdown_release(void)
{
    if (READ_ONCE(nm_shutdown_released)) return;
    WRITE_ONCE(nm_shutdown_released, true);
    nm_clear_state(NM_CLEAR_UIDS | NM_CLEAR_RULES);
    flush_work(&nm_reclaim_work);
}


/** Rule preparation (validate from userspace) **/
static int nm_unwrap_virtual_backing(struct path *path)
{
    struct inode *inode = d_backing_inode(path->dentry);
    struct nm_inode_info *info;
    struct path backing;

    if (!nm_inode_is_virtual(inode)) return 0;
    info = READ_ONCE(inode->i_private);
    if (!info || !info->r_path.dentry || !info->r_path.mnt) return -EINVAL;

    backing = info->r_path;
    path_get(&backing);
    path_put(path);
    *path = backing;
    return 0;
}

static int nm_prepare_rule(const char *r_path, u32 flags, unsigned int uid, unsigned int uid_end,
                           unsigned int deny_start, unsigned int deny_end, struct nm_rule *out)
{
    if (flags & ~(NM_FLAG_VIRTUAL_DIR | NM_FLAG_WHITEOUT | NM_FLAG_OPAQUE)) return -EINVAL;
    if ((flags & NM_FLAG_WHITEOUT) && (flags & (NM_FLAG_VIRTUAL_DIR | NM_FLAG_OPAQUE))) return -EINVAL;
    bool backed = !(flags & (NM_FLAG_WHITEOUT | NM_FLAG_VIRTUAL_DIR));
    if (backed && !r_path) return -EINVAL;
    if (flags & NM_FLAG_VIRTUAL_DIR) flags |= NM_FLAG_IS_DIR;

    memset(out, 0, sizeof(*out));
    out->flags = flags;
    out->target_uid = uid;
    out->uid_end = uid_end;
    out->deny_start = deny_start;
    out->deny_end = deny_end;
    if (backed) {
        int err = kern_path(r_path, 0, &out->r_path);
        if (err) return err;
        err = nm_unwrap_virtual_backing(&out->r_path);
        if (err) {
            path_put(&out->r_path);
            return err;
        }
        struct inode *inode = d_backing_inode(out->r_path.dentry);
        if (!inode || nm_inode_is_virtual(inode) || (!S_ISDIR(inode->i_mode) && (flags & NM_FLAG_OPAQUE))) {
            path_put(&out->r_path);
            return -EINVAL;
        }
        if ((err = nm_hijack_superblock(out->r_path.dentry->d_sb, false))) {
            path_put(&out->r_path);
            return err;
        }
        if (S_ISDIR(inode->i_mode)) out->flags |= NM_FLAG_IS_DIR;
        out->d_type = nm_mode_to_dtype(inode->i_mode);
    }
    return 0;
}

static inline void nm_copy_rule(struct nm_rule *dst, const struct nm_rule *src)
{
    *dst = *src;
    if (dst->r_path.dentry) path_get(&dst->r_path);
}

static void nm_prepare_native_file(struct nm_node *node, struct nm_node *parent_node, const struct path *parent, const char *name)
{
    struct nm_rule_array *rules;
    bool record, nativable;

    if (READ_ONCE(node->parent) != parent_node)
        node->flags &= ~(NM_NODE_STOCK_EXISTS | NM_NODE_STOCK_ABSENT | NM_NODE_STOCK_SAME_TYPE | NM_NODE_NATIVE_FILE);

    if (!nm_is_native_fs_supported(parent->dentry->d_sb)) return;

    rules = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex));
    {
        struct inode *pi = d_backing_inode(parent->dentry);
        record = pi && !IS_ENCRYPTED(pi);
    }
    nativable = rules && !rules->rules[0].flags && rules->rules[0].r_path.dentry &&
                !rcu_access_pointer(parent_node->rules);
    if (nativable) {
        struct inode *bi = d_backing_inode(rules->rules[0].r_path.dentry);
        nativable = bi && S_ISREG(bi->i_mode);
    }
    if (!record && !nativable) return;
    if (record && rules) {
        bool emitting = false, has_whiteout = false;
        for (int i = 0; i < rules->count; i++) {
            if (rules->rules[i].flags & NM_FLAG_WHITEOUT) has_whiteout = true;
            else emitting = true;
        }
        if (!emitting && !has_whiteout) return;
    }

    struct path path;
    int err = vfs_path_lookup(parent->dentry, parent->mnt, name, 0, &path);
    if (err == -ENOENT) {
        if (record) node->flags |= NM_NODE_STOCK_ABSENT;
        return;
    }
    if (err) return;

    struct inode *inode = d_backing_inode(path.dentry);
    if (path.dentry->d_parent == parent->dentry) {
        if (record) {
            u8 stock = nm_mode_to_dtype(inode->i_mode);
            bool same = true;
            node->stock_dtype = stock;
            node->stock_ino = inode->i_ino;
            if (inode->i_nlink == 1) node->v_ino = inode->i_ino;
            node->flags |= NM_NODE_STOCK_EXISTS;
            for (int i = 0; rules && i < rules->count; i++) {
                struct nm_rule *r = &rules->rules[i];
                u8 want;
                if (r->flags & NM_FLAG_WHITEOUT) continue;
                want = (r->flags & NM_FLAG_VIRTUAL_DIR) ? DT_DIR : r->d_type;
                if (want != stock) { same = false; break; }
            }
            if (same) node->flags |= NM_NODE_STOCK_SAME_TYPE;
        }
        if (nativable && S_ISREG(inode->i_mode) && inode->i_nlink == 1) {
            node->v_ino = inode->i_ino;
            node->flags |= NM_NODE_NATIVE_FILE;
        }
    }
    path_put(&path);
}

/** Virtual topology generation **/
static int nm_generate_virtual_topology(struct nm_node *target, unsigned int uid, bool *dropped)
{
    struct nm_node *anc, *child = target, *parent;
    struct hlist_node *h_tmp;
    int len = target->path_len, err = 0, vbase_len = 0;
    int slash = 0, p_len = 0;
    HLIST_HEAD(pending);

    for (int plen = len; plen > 1;) {
        slash = plen - 1;
        while (slash > 0 && target->path[slash] != '/') slash--;
        p_len = slash ? slash : 1;
        if ((anc = nm_find_node(target->path, p_len, nm_name_hash(target->path, p_len)))) {
            if (rcu_dereference_protected(anc->rules, lockdep_is_held(&nm_mutex)) == &nm_virtual_parent_rules)
                vbase_len = p_len;
            break;
        }
        plen = p_len;
    }

    while (len > 1) {
        slash = len - 1;
        while (slash > 0 && target->path[slash] != '/') slash--;
        p_len = slash ? slash : 1;
        const char *name = target->path + slash + 1;
        int name_len = len - slash - 1;
        u32 hash = nm_name_hash(target->path, p_len);

        if ((parent = nm_find_node(target->path, p_len, hash))) {
            struct nm_rule_array *prules = rcu_dereference_protected(parent->rules, lockdep_is_held(&nm_mutex));
            if (!prules) {
                if (!parent->pinned_path.dentry) { err = -ENOENT; break; }
                nm_prepare_native_file(child, parent, &parent->pinned_path, name);
                if (!(err = nm_hijack_dir_ops(parent, d_backing_inode(parent->pinned_path.dentry))) &&
                    !(err = nm_inject_child_locked(parent, child, name, name_len))) {
                    nm_drop_child_dentry(parent->pinned_path.dentry, name, name_len);
                    *dropped = true;
                }
                break;
            }

            struct nm_rule *rule = nm_select_rule(parent, uid);
            struct path anchor;
            bool have_anchor = false, parent_is_dir = !!(parent->flags & NM_NODE_HAS_ANCHOR);

            for (int i = 0; !parent_is_dir && i < prules->count; i++)
                if (prules->rules[i].flags & NM_FLAG_IS_DIR) parent_is_dir = true;
            if ((rule && !(rule->flags & NM_FLAG_IS_DIR)) || !parent_is_dir) { err = -ENOTDIR; break; }

            have_anchor = (parent->flags & NM_NODE_HAS_ANCHOR) && !nm_open_native_dir(parent->path, &anchor);
            if (have_anchor)
                nm_prepare_native_file(child, parent, &anchor, name);
            if (have_anchor && (err = nm_hijack_dir_ops(parent, d_backing_inode(anchor.dentry)))) {
                path_put(&anchor);
                break;
            }

            if (!(err = nm_inject_child_locked(parent, child, name, name_len)) && have_anchor) {
                nm_drop_child_dentry(anchor.dentry, name, name_len);
                *dropped = true;
            }
            if (have_anchor) path_put(&anchor);
            break;
        }

        struct path path;
        int found = -ENOENT;
        if (!vbase_len) {
            char saved = target->path[p_len];
            target->path[p_len] = '\0';
            found = kern_path(target->path, LOOKUP_FOLLOW, &path);
            target->path[p_len] = saved;
        }
        if (!found) {
            struct inode *inode = d_backing_inode(path.dentry);
            struct nm_node *anchor = NULL;
            bool virtual = inode->i_op == &nm_dir_iops;
            bool anchor_fresh = false;
            if (!S_ISDIR(inode->i_mode)) {
                err = -ENOTDIR;
            } else if (virtual) {
                struct nm_inode_info *pinfo = READ_ONCE(inode->i_private);
                anchor = pinfo ? pinfo->node : NULL;
                if (anchor) atomic_inc(&anchor->refs);
                else err = -EOPNOTSUPP;
            } else {
                struct nm_dir_ops *ops = nm_get_dir_ops(inode);
                anchor = ops ? rcu_dereference_protected(ops->node, lockdep_is_held(&nm_mutex)) : NULL;
                if (anchor && (rcu_access_pointer(anchor->children) || rcu_access_pointer(anchor->rules))) {
                    atomic_inc(&anchor->refs);
                } else {
                    anchor = nm_alloc_node(target->path, p_len, hash);
                    if (IS_ERR(anchor)) {
                        err = PTR_ERR(anchor);
                        anchor = NULL;
                    } else {
                        anchor->v_ino = inode->i_ino;
                        anchor->flags = NM_NODE_HAS_ANCHOR;
                        anchor_fresh = true;
                    }
                }
            }
            if (!err && !virtual) {
                nm_prepare_native_file(child, anchor, &path, name);
                err = nm_hijack_dir_ops(anchor, inode);
            }
            if (!err && !(err = nm_inject_child_locked(anchor, child, name, name_len))) {
                if (anchor_fresh) {
                    anchor->pinned_path = path;
                    path_get(&anchor->pinned_path);
                    hash_add(nm_nodes_ht, &anchor->ht_node, anchor->path_hash);
                }
                nm_drop_child_dentry(path.dentry, name, name_len);
                *dropped = true;
            }
            if (anchor && (!anchor_fresh || err)) nm_node_put(anchor);
            path_put(&path);
            break;
        }

        parent = nm_alloc_node(target->path, p_len, hash);
        if (IS_ERR(parent)) { err = PTR_ERR(parent); break; }
        RCU_INIT_POINTER(parent->rules, &nm_virtual_parent_rules);

        hlist_add_head(&parent->ht_node, &pending);
        err = nm_inject_child_locked(parent, child, name, name_len);
        if (err) break;
        child = parent;
        len = p_len;
    }

    hlist_for_each_entry_safe(parent, h_tmp, &pending, ht_node) {
        hlist_del(&parent->ht_node);
        if (!err) hash_add(nm_nodes_ht, &parent->ht_node, parent->path_hash);
        else {
            nm_delete_child_locked(parent, false);
            nm_publish_child_view_locked(parent, NULL);
            nm_retire_node_locked(parent);
        }
    }
    return err;
}

/*** Rule Operations ***/

static void nm_invalidate_cached_child(const char *path, u16 len)
{
    char *buf;
    const char *slash = NULL;
    struct path parent;

    for (u16 i = 0; i < len; i++)
        if (path[i] == '/') slash = path + i;
    if (!slash || slash == path) return;

    buf = kmemdup_nul(path, (size_t)(slash - path), GFP_KERNEL);
    if (!buf) return;
    if (kern_path(buf, LOOKUP_FOLLOW, &parent)) {
        kfree(buf);
        return;
    }
    kfree(buf);

    nm_drop_child_dentry(parent.dentry, slash + 1, len - (u16)(slash - path) - 1);
    path_put(&parent);
}

static int nm_add_rule_locked(const char *v_path, const char *r_path, u16 v_len, u16 r_len, u32 flags,
                              unsigned int uid, unsigned int uid_end, unsigned int deny_start, unsigned int deny_end)
{
    struct nm_rule new_rule;
    struct nm_node *node;
    struct nm_rule_array *old, *array;
    int pos = 0, count, new_count, err = 0, j = 0;
    bool fresh, attach_parent, replace = false, dropped = false;

    if (READ_ONCE(nm_shutdown_released))
        return -ESHUTDOWN;

    while (v_len > 1 && v_path[v_len - 1] == '/') v_len--;
    if (v_len <= 1 || v_path[0] != '/' || uid > uid_end) return -EINVAL;
    for (u16 i = 1; i < v_len; i++) {
        u16 start = i;
        while (i < v_len && v_path[i] != '/') {
            if (!v_path[i]) return -EINVAL;
            i++;
        }
        u16 len = i - start;
        if (!len || (len <= 2 && v_path[start] == '.' && (len == 1 || v_path[start + 1] == '.'))) return -EINVAL;
    }

    if (deny_start || deny_end) {
        if (!deny_start || !deny_end) return -EINVAL;
        if (deny_start > deny_end) { unsigned int t = deny_start; deny_start = deny_end; deny_end = t; }
        if (deny_start < uid || deny_end > uid_end) return -EINVAL;
    }

    if (!deny_start && !deny_end && uid == 0 && uid_end == UINT_MAX) uid_end = 0;

    char *r_buf = NULL;
    if (r_path && r_len && !(r_buf = kmemdup_nul(r_path, r_len, GFP_KERNEL))) return -ENOMEM;

    err = nm_prepare_rule(r_buf, flags, uid, uid_end, deny_start, deny_end, &new_rule);
    kfree(r_buf);
    if (err) return err;

    u32 hash = nm_name_hash(v_path, v_len);
    fresh = !(node = nm_find_node(v_path, v_len, hash));
    if (fresh && IS_ERR((node = nm_alloc_node(v_path, v_len, hash)))) {
        err = PTR_ERR(node);
        goto out_rule;
    }

    if (fresh && (new_rule.flags & NM_FLAG_IS_DIR))
        nm_resolve_anchor_locked(node);

    if (new_rule.flags & NM_FLAG_OPAQUE)
        node->flags |= NM_NODE_HAS_OPAQUE;

    old = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex));
    attach_parent = !old;
    count = old ? old->count : 0;

    if (uid == 0 && uid_end == 0) {
        replace = count && old->uid_count != count;
    } else {
        while (pos < count && (old->rules[pos].target_uid < uid || (old->rules[pos].target_uid == uid && old->rules[pos].uid_end < uid_end))) pos++;
        replace = pos < count && old->rules[pos].target_uid == uid && old->rules[pos].uid_end == uid_end;
        if (!replace && old) {
            for (int i = count - old->uid_count; i < count; i++) {
                if (nm_rules_overlap(&old->rules[i], &new_rule)) { err = -EEXIST; goto out_node; }
            }
        }
    }

    new_count = count + !replace;
    if (!(array = nm_alloc_rule_array(new_count))) {
        err = -ENOMEM;
        goto out_node;
    }

    for (int i = 0; i < pos; i++, j++) nm_copy_rule(&array->rules[j], &old->rules[i]);
    array->rules[j++] = new_rule;
    for (int i = pos + replace; i < count; i++, j++) nm_copy_rule(&array->rules[j], &old->rules[i]);
    array->uid_count = new_count - (!array->rules[0].target_uid && !array->rules[0].uid_end);

    if (attach_parent) {
        rcu_assign_pointer(node->rules, array);
        if ((err = nm_generate_virtual_topology(node, uid, &dropped))) {
            if (fresh) {
                nm_delete_child_locked(node, false);
                nm_retire_node_locked(node);
            } else {
                RCU_INIT_POINTER(node->rules, NULL);
                nm_retire_array_locked(array);
            }
            return err;
        }
        if (fresh) hash_add(nm_nodes_ht, &node->ht_node, node->path_hash);
    } else {
        nm_publish_rules_locked(node, array, old);
    }

    if (!attach_parent || (!dropped && (!node->parent ||
        rcu_dereference_protected(node->parent->rules, lockdep_is_held(&nm_mutex)) != &nm_virtual_parent_rules)))
        nm_invalidate_cached_child(node->path, node->path_len);
    return 0;

out_node: if (fresh) kfree(node);
out_rule: if (new_rule.r_path.dentry) path_put(&new_rule.r_path);
          return err;
}

static int nm_del_rule_locked(const char *path, u16 len, unsigned int uid,
                              unsigned int uid_end, unsigned int deny_start, unsigned int deny_end)
{
    struct nm_node *node;
    struct nm_rule_array *old, *array;
    int pos = 0, new_count;
    bool stub_virtual = false;

    while (len > 1 && path[len - 1] == '/') len--;
    if (!deny_start && !deny_end && uid == 0 && uid_end == UINT_MAX) uid_end = 0;
    if (!(node = nm_find_node(path, len, nm_name_hash(path, len))) || !(old = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex)))) return 0;
    while (pos < old->count &&
           (old->rules[pos].target_uid != uid || old->rules[pos].uid_end != uid_end ||
            old->rules[pos].deny_start != deny_start || old->rules[pos].deny_end != deny_end)) pos++;
    if (pos == old->count) return 0;

    if (rcu_access_pointer(node->children) && ((old->rules[pos].flags & NM_FLAG_IS_DIR) || !pos || old->uid_count == old->count)) {
        if (old->rules[pos].flags & NM_FLAG_VIRTUAL_DIR) return 0;
        if (old->count == 1 && (node->flags & NM_NODE_HAS_ANCHOR))
            return nm_revert_to_anchor_locked(node, old);
        if (!old->uid_count) {
            nm_publish_rules_locked(node, &nm_virtual_parent_rules, old);
            return 0;
        }
        stub_virtual = true;
    }

    if (!stub_virtual && old->count == 1)
        return nm_unlink_branch_locked(node, false);

    new_count = stub_virtual ? old->count : old->count - 1;

    if (!(array = nm_alloc_rule_array(new_count))) return -ENOMEM;

    for (int i = 0; i < pos; i++) nm_copy_rule(&array->rules[i], &old->rules[i]);
    if (stub_virtual)
        array->rules[pos] = (struct nm_rule){
            .target_uid = uid, .uid_end = uid_end,
            .deny_start = deny_start, .deny_end = deny_end,
            .flags = NM_FLAG_IS_DIR | NM_FLAG_VIRTUAL_DIR,
        };
    for (int i = pos + 1, j = pos + stub_virtual; i < old->count; i++, j++) nm_copy_rule(&array->rules[j], &old->rules[i]);
    array->uid_count = new_count - (!array->rules[0].target_uid && !array->rules[0].uid_end);

    nm_publish_rules_locked(node, array, old);
    return 0;
}

#define NM_LIST_SKIP_BITS 20
#define NM_LIST_IDX_MASK ((1U << NM_LIST_SKIP_BITS) - 1U)

static __always_inline __no_sanitize_undefined int nm_list_rules(struct nm_payload *payload, size_t avail, u32 *next_arg)
{
    u32 start_bkt = payload->arg1 >> NM_LIST_SKIP_BITS;
    u32 skip = payload->arg1 & NM_LIST_IDX_MASK;
    u32 bkt, bkt_idx = 0;
    char *buf_ptr = payload->buffer;
    char *buf_end = payload->buffer + avail;
    int status = 0;

    BUILD_BUG_ON(NM_NODE_HT_BITS + NM_LIST_SKIP_BITS > 32);

    *next_arg = ~0U;
    if (start_bkt >= HASH_SIZE(nm_nodes_ht)) {
        payload->data_size = 0;
        return 0;
    }

    mutex_lock(&nm_mutex);
    for (bkt = start_bkt; bkt < HASH_SIZE(nm_nodes_ht); bkt++, skip = 0) {
        struct nm_node *node;
        bkt_idx = 0;
        hlist_for_each_entry(node, &nm_nodes_ht[bkt], ht_node) {
            struct nm_rule_array *rules = rcu_dereference_protected(node->rules, lockdep_is_held(&nm_mutex));
            if (!rules) continue;
            for (int i = 0; i < rules->count; i++, bkt_idx++) {
                struct nm_rule *r = &rules->rules[i];
                char *p = NULL;
                const char *q;
                int r_len_str = 0;
                size_t head_len;

                if (bkt == start_bkt && bkt_idx < skip) continue;

                head_len = sizeof(struct nm_rule_hdr) + node->path_len;
                if (head_len > (size_t)(buf_end - buf_ptr)) goto list_full;
                if (r->r_path.dentry) {
                    p = d_path(&r->r_path, buf_ptr + head_len, buf_end - (buf_ptr + head_len));
                    if (IS_ERR(p)) {
                        if (PTR_ERR(p) == -ENAMETOOLONG) goto list_full;
                        status = PTR_ERR(p);
                        goto list_done;
                    }
                    q = p;
                    while (q < buf_end && *q) q++;
                    r_len_str = q - p;
                }
                if (head_len + r_len_str > (size_t)(buf_end - buf_ptr)) goto list_full;
                if (p && p != buf_ptr + head_len) memmove(buf_ptr + head_len, p, r_len_str);
                *(struct nm_rule_hdr *)buf_ptr = (struct nm_rule_hdr){
                    .flags = r->flags, .v_len = node->path_len, .r_len = r_len_str,
                    .uid = r->target_uid, .uid_end = r->uid_end,
                    .deny_start = r->deny_start, .deny_end = r->deny_end
                };
                buf_ptr += sizeof(struct nm_rule_hdr);
                memcpy(buf_ptr, node->path, node->path_len);
                buf_ptr += node->path_len + r_len_str;
            }
        }
    }
    goto list_done;

list_full:
    if (buf_ptr == payload->buffer) status = -ENAMETOOLONG;
    *next_arg = (bkt << NM_LIST_SKIP_BITS) | (bkt_idx & NM_LIST_IDX_MASK);
list_done:
    mutex_unlock(&nm_mutex);
    payload->data_size = buf_ptr - payload->buffer;
    return status;
}

static void nm_clear_state(int clear_flags)
{
    mutex_lock(&nm_mutex);
    if (clear_flags & NM_CLEAR_UIDS) {
        struct nm_uid_array *old = rcu_dereference_protected(nm_uids, lockdep_is_held(&nm_mutex));
        RCU_INIT_POINTER(nm_uids, NULL);
        nm_uid_check_disarm();
        if (old) kfree_rcu(old, rcu);
    }
    if (clear_flags & NM_CLEAR_RULES) {
        struct nm_node *node;
        struct hlist_node *tmp;
        int bkt;
        hash_for_each_safe(nm_nodes_ht, bkt, tmp, node, ht_node) {
            nm_publish_child_view_locked(node, NULL);
            hash_del(&node->ht_node);
            nm_retire_node_locked(node);
        }
    }
    if (clear_flags & NM_CLEAR_EXIT) {
        WRITE_ONCE(nm_block_isolated_uids, false);
        nm_uid_check_disarm();
        nm_restore_superblocks();
    }
    mutex_unlock(&nm_mutex);
}

/*** UIDs Array RCU Management ***/

static __always_inline int nm_uid_add(uid_t target)
{
    struct nm_uid_array *old, *new_arr;
    int count = 0;

    if ((old = rcu_dereference_protected(nm_uids, lockdep_is_held(&nm_mutex)))) {
        for (int i = 0; i < (count = old->count); i++) if (old->uids[i] == target) return -EEXIST;
    }

    if (!(new_arr = kmalloc(sizeof(*new_arr) + (count + 1) * sizeof(uid_t), GFP_KERNEL)))
        return -ENOMEM;

    new_arr->count = count + 1;
    if (old) {
        memcpy(new_arr->uids, old->uids, count * sizeof(uid_t));
        memcpy(new_arr->bloom_mask, old->bloom_mask, sizeof(new_arr->bloom_mask));
    } else {
        memset(new_arr->bloom_mask, 0, sizeof(new_arr->bloom_mask));
    }
    new_arr->uids[count] = target;
    nm_uid_bloom_set(new_arr, target);
    nm_uid_check_arm();
    rcu_assign_pointer(nm_uids, new_arr);
    if (old) kfree_rcu(old, rcu);
    return 0;
}

static __always_inline int nm_uid_del(uid_t target)
{
    struct nm_uid_array *old, *new_arr = NULL;
    int count, target_idx = -1;

    if (!(old = rcu_dereference_protected(nm_uids, lockdep_is_held(&nm_mutex)))) return -ENOENT;
    for (int i = 0; i < (count = old->count); i++) if (old->uids[i] == target) { target_idx = i; break; }
    if (target_idx < 0) return -ENOENT;

    if (count > 1) {
        if (!(new_arr = kmalloc(sizeof(*new_arr) + (count - 1) * sizeof(uid_t), GFP_KERNEL))) return -ENOMEM;
        new_arr->count = count - 1;
        if (target_idx > 0) memcpy(new_arr->uids, old->uids, target_idx * sizeof(uid_t));
        if (target_idx < count - 1) memcpy(new_arr->uids + target_idx, old->uids + target_idx + 1, (count - target_idx - 1) * sizeof(uid_t));
        memset(new_arr->bloom_mask, 0, sizeof(new_arr->bloom_mask));
        for (int i = 0; i < new_arr->count; i++)
            nm_uid_bloom_set(new_arr, new_arr->uids[i]);
    }

    rcu_assign_pointer(nm_uids, new_arr);
    nm_uid_check_disarm();
    kfree_rcu(old, rcu);
    return 0;
}

/*** Payload Communication API ***/

static __no_sanitize_undefined int nm_process_payload(unsigned long user_addr, u32 size)
{
    struct nm_payload *payload;
    struct page *pages_stack[16];
    struct page **pages = pages_stack;
    unsigned long pg_off = offset_in_page(user_addr);
    unsigned int nr_pages;
    void *kaddr;
    char *buf_ptr, *buf_end;
    size_t avail;
    int pinned, ret = -EFAULT;

    if (!size) size = sizeof(*payload);
    if (size < sizeof(*payload) || size > NM_MAX_PAYLOAD || pg_off + sizeof(*payload) > PAGE_SIZE)
        return -EINVAL;

    nr_pages = (pg_off + size + PAGE_SIZE - 1) >> PAGE_SHIFT;
    if (nr_pages > ARRAY_SIZE(pages_stack) &&
        !(pages = kmalloc_array(nr_pages, sizeof(*pages), GFP_KERNEL)))
        return -ENOMEM;

    pinned = get_user_pages_fast(user_addr & PAGE_MASK, nr_pages, FOLL_WRITE, pages);
    if (pinned != nr_pages) {
        ret = pinned < 0 ? pinned : -EFAULT;
        goto out;
    }

    if (nr_pages == 1) {
        kaddr = kmap(pages[0]);
    } else {
        kaddr = vmap(pages, nr_pages, VM_MAP, PAGE_KERNEL);
        if (!kaddr) { ret = -ENOMEM; goto out; }
    }

    payload = (void *)((char *)kaddr + pg_off);
    if (payload->magic != NM_MAGIC_SIG) goto out_map;

    avail = size - offsetof(struct nm_payload, buffer);
    payload->status = 0;

    switch (payload->cmd) {
        case NM_CMD_GET_VERSION: {
            size_t vlen = strlen(NOMOUNT_VERSION);
            if (vlen > avail) { payload->status = -EINVAL; break; }
            memcpy(payload->buffer, NOMOUNT_VERSION, (payload->data_size = vlen));
            break;
        }

        case NM_CMD_ADD_RULE: {
            unsigned int data_size = payload->data_size, offset = payload->arg1;
            if (data_size > avail || offset > data_size) { payload->status = -EINVAL; break; }
            buf_ptr = payload->buffer + offset;
            buf_end = payload->buffer + data_size;
            mutex_lock(&nm_mutex);
            while (buf_ptr < buf_end) {
                struct nm_rule_hdr h;
                int err;
                if ((size_t)(buf_end - buf_ptr) < sizeof(h)) {
                    if (!payload->status || payload->status == -EEXIST) payload->status = -EINVAL;
                    break;
                }
                h = *(struct nm_rule_hdr *)buf_ptr;
                if (unlikely(!h.v_len || h.v_len >= PATH_MAX || h.r_len >= PATH_MAX) ||
                        h.v_len + h.r_len > (size_t)(buf_end - buf_ptr) - sizeof(h)) {
                    if (!payload->status || payload->status == -EEXIST) payload->status = -EINVAL;
                    break;
                }
                buf_ptr += sizeof(h);
                err = nm_add_rule_locked(buf_ptr, buf_ptr + h.v_len, h.v_len, h.r_len, h.flags, h.uid, h.uid_end, h.deny_start, h.deny_end);
                if (err && (!payload->status || (payload->status == -EEXIST && err != -EEXIST))) payload->status = err;
                buf_ptr += (size_t)(h.v_len + h.r_len);
            }
            mutex_unlock(&nm_mutex);
            payload->arg1 = buf_ptr - payload->buffer;
            break;
        }

        case NM_CMD_DEL_RULE: {
            unsigned int data_size = payload->data_size, offset = payload->arg1;
            if (data_size > avail || offset > data_size) { payload->status = -EINVAL; break; }
            buf_ptr = payload->buffer + offset;
            buf_end = payload->buffer + data_size;
            mutex_lock(&nm_mutex);
            while (buf_ptr < buf_end) {
                struct nm_del_hdr h;
                int err;
                if ((size_t)(buf_end - buf_ptr) < sizeof(h)) { payload->status = -EINVAL; break; }
                h = *(struct nm_del_hdr *)buf_ptr;
                if (!h.v_len || h.v_len > (size_t)(buf_end - buf_ptr) - sizeof(h)) { payload->status = -EINVAL; break; }
                buf_ptr += sizeof(h);
                err = nm_del_rule_locked(buf_ptr, h.v_len, h.uid, h.uid_end, h.deny_start, h.deny_end);
                if (!payload->status) payload->status = err;
                buf_ptr += h.v_len;
            }
            mutex_unlock(&nm_mutex);
            payload->arg1 = buf_ptr - payload->buffer;
            break;
        }

        case NM_CMD_ADD_UID:
            mutex_lock(&nm_mutex);
            payload->status = nm_uid_add(payload->target_uid);
            mutex_unlock(&nm_mutex);
            break;

        case NM_CMD_DEL_UID:
            mutex_lock(&nm_mutex);
            payload->status = nm_uid_del(payload->target_uid);
            mutex_unlock(&nm_mutex);
            break;

        case NM_CMD_BLOCK_ISOLATED_UIDS:
            mutex_lock(&nm_mutex);
            WRITE_ONCE(nm_block_isolated_uids, payload->arg1 != 0);
            if (payload->arg1) nm_uid_check_arm();
            else nm_uid_check_disarm();
            mutex_unlock(&nm_mutex);
            break;

        case NM_CMD_GET_ISOLATED_STATE:
            if (avail < 2) { payload->status = -EINVAL; break; }
            payload->buffer[0] = READ_ONCE(nm_block_isolated_uids) ? '1' : '0';
            payload->buffer[1] = '\n';
            payload->data_size = 2;
            break;

        case NM_CMD_CLEAR_ALL:
        case NM_CMD_CLEAR_UIDS:
        case NM_CMD_CLEAR_RULES:
            nm_clear_state((payload->cmd == NM_CMD_CLEAR_ALL) ? (NM_CLEAR_UIDS | NM_CLEAR_RULES) :
                           (payload->cmd == NM_CMD_CLEAR_UIDS) ? NM_CLEAR_UIDS : NM_CLEAR_RULES);
            break;

        case NM_CMD_GET_LIST: {
            u32 next_arg;
            int err = nm_list_rules(payload, avail, &next_arg);
            if (!payload->status) payload->status = err;
            payload->arg1 = next_arg;
            break;
        }

        case NM_CMD_GET_UIDS: {
            u32 *out = (u32 *)payload->buffer;
            u32 start_idx = payload->arg1;
            struct nm_uid_array *arr;
            int count = 0;

            rcu_guard();
            if ((arr = rcu_dereference(nm_uids))) {
                while (start_idx < arr->count && count < (avail / sizeof(*out))) {
                    out[count++] = arr->uids[start_idx++];
                }
            }
            payload->data_size = count * sizeof(*out);
            payload->arg1 = arr && start_idx < arr->count ? start_idx : ~0U;
            break;
        }
    }

    ret = 0;
out_map:
    if (nr_pages == 1) kunmap(pages[0]);
    else vunmap(kaddr);
    for (int i = 0; i < pinned; i++) {
        struct page *head = compound_head(pages[i]);
        if (i == 0 || head != compound_head(pages[i - 1]))
            set_page_dirty_lock(head);
    }
out:
    for (int i = 0; i < pinned; i++) put_page(pages[i]);
    if (pages != pages_stack) kfree(pages);
    return ret;
}

static int nm_key_preparse(struct key_preparsed_payload *prep)
{
    unsigned long user_addr = 0;
    u32 total_size = 0;

    if (!capable(CAP_SYS_ADMIN)) return -ENODEV;
    if (prep->datalen == sizeof(struct nm_key_payload)) {
        struct nm_key_payload kp;
        memcpy(&kp, prep->data, sizeof(kp));
        if (unlikely(kp.flags || kp.total_size < sizeof(struct nm_payload))) return -EINVAL;
        user_addr = kp.user_addr;
        total_size = kp.total_size;
    } else if (prep->datalen == 8) user_addr = *(u64 *)prep->data;
    else if (prep->datalen == 4) user_addr = *(u32 *)prep->data;
    else return -EINVAL;
    if (user_addr) nm_process_payload(user_addr, total_size);
    return -ECANCELED;
}

static int dummy_key_instantiate(struct key *key, struct key_preparsed_payload *prep) { return -EINVAL; }
static void dummy_key_free_preparse(struct key_preparsed_payload *prep) { }

static struct key_type nm_key_type = {
    .name = "nomount",
    .preparse = nm_key_preparse,
    .free_preparse = dummy_key_free_preparse,
    .instantiate = dummy_key_instantiate,
};

#ifdef MODULE
static struct kobject *mod_kobj_parent_backup;
#endif

static int __init nomount_init(void)
{
    mutex_init(&nm_mutex);
    int ret = register_key_type(&nm_key_type);
    if (ret) {
        nm_err("Failed to register key type (err: %d)\n", ret);
        return ret;
    } else {
#ifdef MODULE
        mod_kobj_parent_backup = THIS_MODULE->mkobj.kobj.parent;
        kobject_del(&THIS_MODULE->mkobj.kobj);
#endif
        get_random_bytes(&nm_name_salt, sizeof(nm_name_salt));
        nm_info("Loaded successfully, version %s\n", NOMOUNT_VERSION);
    }
    return 0;
}

static void __exit nomount_exit(void)
{
#ifdef MODULE
    if (!THIS_MODULE->mkobj.kobj.state_in_sysfs) {
        int ret = kobject_add(&THIS_MODULE->mkobj.kobj, mod_kobj_parent_backup, "%s", THIS_MODULE->name);
        nm_debug("kobject_add ret: %d\n", ret);
        if (ret) nm_err("kobject_add failed at exit: %d\n", ret);
	}
#endif
    unregister_key_type(&nm_key_type);
    nm_clear_state(NM_CLEAR_UIDS | NM_CLEAR_RULES | NM_CLEAR_EXIT);
    flush_work(&nm_reclaim_work);
    rcu_barrier();
    while (atomic_read(&nm_node_rcu_pending))
        rcu_barrier();
    nm_info("Unloaded successfully\n");
}

MODULE_LICENSE("GPL");
MODULE_VERSION(NOMOUNT_VERSION);
MODULE_AUTHOR("maxsteeel");
MODULE_DESCRIPTION("NoMount Path Redirection VFS Subsystem");

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
MODULE_IMPORT_NS("ANDROID_GKI_VFS_EXPORT_ONLY");
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 0, 0)
MODULE_IMPORT_NS(VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver);
MODULE_IMPORT_NS(ANDROID_GKI_VFS_EXPORT_ONLY);
#endif

fs_initcall(nomount_init);
module_exit(nomount_exit);
