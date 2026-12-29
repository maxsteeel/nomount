# Makefile for NoMount

ifeq ($(filter /%,$(src)),)
NM_REAL_PATH := $(realpath $(srctree)/$(src))
else
NM_REAL_PATH := $(realpath $(src))
endif

NOMOUNT_COMMITS := $(shell \
    d='$(NM_REAL_PATH)'; \
    while [ -n "$$d" ] && [ "$$d" != "/" ] && [ ! -d "$$d/.git" ]; do d=$$(dirname "$$d"); done; \
    if [ -d "$$d/.git" ] && git -C "$$d" remote get-url origin 2>/dev/null | grep -q 'nomount'; then \
        git -C "$$d" rev-list --count HEAD 2>/dev/null; \
    fi)

ifneq ($(NOMOUNT_COMMITS),)
ccflags-y += -DNOMOUNT_COMMIT_COUNT=\"$(NOMOUNT_COMMITS)\"
endif

obj-$(CONFIG_NOMOUNT) += nomount.o
ccflags-y += -std=gnu11 -Wno-declaration-after-statement -O3 -fno-stack-protector

ifeq ($(shell grep -qE '\(\*[[:space:]]*__get\)' $(srctree)/include/linux/xattr.h 2>/dev/null && echo 1 || echo 0),1)
ccflags-y += -DNM_HAS_XATTR__GET
endif

# Older kernels may backport the four-argument statx/getattr API.
ifeq ($(shell grep -qE 'vfs_getattr_nosec([^;]*,){3}' $(srctree)/include/linux/fs.h 2>/dev/null && echo 1 || echo 0),1)
ccflags-y += -DNM_HAS_GETATTR_REQUEST_MASK
endif

# struct kstat attribute fields may be partially backported.
ifeq ($(shell grep -qE '\battributes;' $(srctree)/include/linux/stat.h 2>/dev/null && echo 1 || echo 0),1)
ccflags-y += -DNM_HAS_KSTAT_ATTRIBUTES
endif
ifeq ($(shell grep -qE '\battributes_mask;' $(srctree)/include/linux/stat.h 2>/dev/null && echo 1 || echo 0),1)
ccflags-y += -DNM_HAS_KSTAT_ATTRIBUTES_MASK
endif

# Some downstream kernels remove ->iterate from file_operations while
# keeping an older LINUX_VERSION_CODE. Detect the field signature directly.
ifeq ($(shell grep -w iterate $(srctree)/include/linux/fs.h 2>/dev/null | grep -q dir_context && echo 1 || echo 0),1)
ccflags-y += -DNM_HAS_ITERATE
endif
