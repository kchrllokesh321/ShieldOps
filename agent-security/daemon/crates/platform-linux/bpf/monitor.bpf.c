// SPDX-License-Identifier: MIT
// Observation-only tracepoint programs. Nothing here returns a deny verdict or
// modifies syscall arguments. A full ring buffer drops the event and increments
// the lost counter; the traced process is never blocked.

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_RINGBUF 27

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, u64 flags) = (void *)2;
static long (*bpf_map_delete_elem)(void *map, const void *key) = (void *)3;
static u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static long (*bpf_probe_read_kernel)(void *dst, u32 size, const void *unsafe_ptr) = (void *)113;
static u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, u32 size) = (void *)16;
static long (*bpf_probe_read_user)(void *dst, u32 size, const void *unsafe_ptr) = (void *)112;
static long (*bpf_probe_read_user_str)(void *dst, u32 size, const void *unsafe_ptr) = (void *)114;
static long (*bpf_probe_read_kernel_str)(void *dst, u32 size, const void *unsafe_ptr) = (void *)115;
static void *(*bpf_ringbuf_reserve)(void *ringbuf, u64 size, u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, u64 flags) = (void *)132;
static long (*bpf_get_ns_current_pid_tgid)(u64 dev, u64 ino, void *nsdata, u32 size) = (void *)120;
#define PATH_LEN 192
#define KIND_FORK 1
#define KIND_EXEC 2
#define KIND_EXIT 3
#define KIND_FILE 4
#define KIND_CONNECT 5

#define OP_READ 1
#define OP_WRITE 2
#define OP_CREATE 3
#define OP_DELETE 4
#define OP_RENAME 5

#define O_ACCMODE 3
#define O_WRONLY 1
#define O_RDWR 2
#define O_CREAT 0x40
#define AT_REMOVEDIR 0x200

struct event {
    u8 kind;
    u8 op;
    u8 proto;
    u8 _pad;
    u32 pid;
    u32 tgid;
    u32 ppid;
    u32 uid;
    u32 flags;
    u64 ktime_ns;
    u16 family;
    u16 port;
    u8 addr[16];
    char comm[16];
    char path[PATH_LEN];
    char path2[PATH_LEN];
} __attribute__((packed));

// Offsets are filled from tracefs at load time so the same object works across
// kernels whose tracepoint layouts differ. 0xffffffff means "field absent".
struct offsets {
    u32 exec_filename;
    u32 exec_pid;
    u32 fork_parent;
    u32 fork_child;
    u32 exit_pid;
    u32 open_filename;
    u32 open_flags;
    u32 openat_filename;
    u32 openat_flags;
    u32 openat2_filename;
    u32 openat2_how;
    u32 unlink_path;
    u32 unlinkat_path;
    u32 unlinkat_flag;
    u32 rename_old;
    u32 rename_new;
    u32 renameat_old;
    u32 renameat_new;
    u32 renameat2_old;
    u32 renameat2_new;
    u32 connect_addr;
    u32 connect_len;
    u32 self_tgid;
    u32 pidns_dev_lo;
    u32 pidns_dev_hi;
    u32 pidns_ino_lo;
    u32 pidns_ino_hi;
};

struct pidns_id {
    u32 pid;
    u32 tgid;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} EVENTS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, struct offsets);
} CONFIG SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, u32);
    __type(value, u32);
} PPIDS SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} LOST SEC(".maps");

char LICENSE[] SEC("license") = "GPL";

static struct offsets *cfg(void) {
    u32 key = 0;
    return bpf_map_lookup_elem(&CONFIG, &key);
}

static void count_lost(void) {
    u32 key = 0;
    u64 *n = bpf_map_lookup_elem(&LOST, &key);
    if (n)
        __sync_fetch_and_add(n, 1);
}

static u32 ppid_of(u32 tgid) {
    u32 *p = bpf_map_lookup_elem(&PPIDS, &tgid);
    return p ? *p : 0;
}

static u64 cfg_u64(u32 lo, u32 hi) {
    return ((u64)hi << 32) | lo;
}

// PIDs from bpf_get_current_pid_tgid() and from sched tracepoints are not always
// the PIDs visible in this process's /proc. Translate to the collector's pid
// namespace so attribution can read /proc/<pid> and so the collector can ignore
// its own thread group.
static int current_ns_id(struct offsets *c, u32 *pid, u32 *tgid) {
    u64 id = bpf_get_current_pid_tgid();
    *pid = (u32)id;
    *tgid = id >> 32;
    if (!c || (!c->pidns_dev_lo && !c->pidns_dev_hi && !c->pidns_ino_lo && !c->pidns_ino_hi))
        return 0;
    struct pidns_id ns;
    ns.pid = 0;
    ns.tgid = 0;
    u64 dev = cfg_u64(c->pidns_dev_lo, c->pidns_dev_hi);
    u64 ino = cfg_u64(c->pidns_ino_lo, c->pidns_ino_hi);
    if (bpf_get_ns_current_pid_tgid(dev, ino, &ns, sizeof(ns)) != 0 || ns.tgid == 0)
        return 0;
    *pid = ns.pid;
    *tgid = ns.tgid;
    return 1;
}

static u32 ns_pid_from_kernel(u32 kernel_pid, u32 kernel_tgid, u32 ns_tgid) {
    if (kernel_tgid == ns_tgid)
        return kernel_pid;
    // Same pid namespace keeps a stable difference between the two numberings
    // at one instant. Fork child ids come from the tracepoint, not from current.
    long delta = (long)kernel_tgid - (long)ns_tgid;
    long translated = (long)kernel_pid - delta;
    if (translated <= 0)
        return kernel_pid;
    return (u32)translated;
}

static struct event *reserve(u8 kind) {
    struct offsets *c = cfg();
    u32 pid = 0, tgid = 0;
    current_ns_id(c, &pid, &tgid);
    if (c && c->self_tgid && tgid == c->self_tgid)
        return 0;
    struct event *e = bpf_ringbuf_reserve(&EVENTS, sizeof(*e), 0);
    if (!e) {
        count_lost();
        return 0;
    }
    __builtin_memset(e, 0, sizeof(*e));
    e->kind = kind;
    e->pid = pid;
    e->tgid = tgid;
    e->ppid = ppid_of(tgid);
    e->uid = (u32)bpf_get_current_uid_gid();
    e->ktime_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    return e;
}

static int read_u32(void *ctx, u32 off, u32 *out) {
    if (off == 0xffffffff)
        return -1;
    return bpf_probe_read_kernel(out, sizeof(*out), (u8 *)ctx + off);
}

static int read_u64(void *ctx, u32 off, u64 *out) {
    if (off == 0xffffffff)
        return -1;
    return bpf_probe_read_kernel(out, sizeof(*out), (u8 *)ctx + off);
}

static u8 open_op(u32 flags) {
    if (flags & O_CREAT)
        return OP_CREATE;
    u32 acc = flags & O_ACCMODE;
    if (acc == O_WRONLY || acc == O_RDWR)
        return OP_WRITE;
    return OP_READ;
}

static int emit_file(u8 op, const char *path_ptr, const char *path2_ptr, u32 flags, int user) {
    struct event *e = reserve(KIND_FILE);
    if (!e)
        return 0;
    e->op = op;
    e->flags = flags;
    long n;
    if (user)
        n = bpf_probe_read_user_str(e->path, PATH_LEN, path_ptr);
    else
        n = bpf_probe_read_kernel_str(e->path, PATH_LEN, path_ptr);
    if (n < 0) {
        bpf_ringbuf_submit(e, 0);
        // Submitted an empty path? Better drop by not... already reserved.
        // Leave it; userspace ignores empty paths. Count nothing extra.
        return 0;
    }
    if (path2_ptr) {
        if (user)
            bpf_probe_read_user_str(e->path2, PATH_LEN, path2_ptr);
        else
            bpf_probe_read_kernel_str(e->path2, PATH_LEN, path2_ptr);
    }
    // Path filtering happens in userspace. Doing the marker scan in the kernel
    // made the verifier reject these programs on this kernel. Collection is
    // still limited to the hooked syscalls; it is not every filesystem operation.
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int on_fork(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    u32 parent = 0, child = 0;
    if (read_u32(ctx, c->fork_parent, &parent) || read_u32(ctx, c->fork_child, &child))
        return 0;
    u32 ns_pid = 0, ns_tgid = 0;
    if (current_ns_id(c, &ns_pid, &ns_tgid)) {
        child = ns_pid_from_kernel(child, parent, ns_tgid);
        parent = ns_tgid;
    }
    bpf_map_update_elem(&PPIDS, &child, &parent, 0);
    struct event *e = reserve(KIND_FORK);
    if (!e)
        return 0;
    e->tgid = child;
    e->pid = child;
    e->ppid = parent;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exec")
int on_exec(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    struct event *e = reserve(KIND_EXEC);
    if (!e)
        return 0;
    u32 loc = 0;
    if (read_u32(ctx, c->exec_filename, &loc) == 0) {
        u32 str_off = loc & 0xffff;
        bpf_probe_read_kernel_str(e->path, PATH_LEN, (u8 *)ctx + str_off);
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int on_exit(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    u32 pid = 0, tgid = 0;
    current_ns_id(c, &pid, &tgid);
    // Thread exits are ignored; only the thread-group leader ends the process.
    if (pid != tgid)
        return 0;
    struct event *e = reserve(KIND_EXIT);
    if (e) {
        e->tgid = tgid;
        e->pid = pid;
        bpf_ringbuf_submit(e, 0);
    }
    bpf_map_delete_elem(&PPIDS, &tgid);
    return 0;
}

static int handle_open(void *ctx, u32 name_off, u32 flags) {
    u64 ptr = 0;
    if (read_u64(ctx, name_off, &ptr) || ptr == 0)
        return 0;
    return emit_file(open_op(flags), (const char *)ptr, 0, flags, 1);
}

SEC("tracepoint/syscalls/sys_enter_open")
int on_open(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    u32 flags = 0;
    u64 raw = 0;
    read_u64(ctx, c->open_flags, &raw);
    flags = (u32)raw;
    return handle_open(ctx, c->open_filename, flags);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int on_openat(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    u64 raw = 0;
    read_u64(ctx, c->openat_flags, &raw);
    return handle_open(ctx, c->openat_filename, (u32)raw);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int on_openat2(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    u64 how = 0;
    u64 flags = 0;
    if (read_u64(ctx, c->openat2_how, &how) == 0 && how)
        bpf_probe_read_user(&flags, sizeof(flags), (void *)how);
    return handle_open(ctx, c->openat2_filename, (u32)flags);
}

SEC("tracepoint/syscalls/sys_enter_unlink")
int on_unlink(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    u64 ptr = 0;
    if (read_u64(ctx, c->unlink_path, &ptr) || !ptr)
        return 0;
    return emit_file(OP_DELETE, (const char *)ptr, 0, 0, 1);
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int on_unlinkat(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    u64 ptr = 0, flag = 0;
    if (read_u64(ctx, c->unlinkat_path, &ptr) || !ptr)
        return 0;
    read_u64(ctx, c->unlinkat_flag, &flag);
    (void)flag;
    return emit_file(OP_DELETE, (const char *)ptr, 0, (u32)flag, 1);
}

static int handle_rename(void *ctx, u32 old_off, u32 new_off) {
    u64 oldp = 0, newp = 0;
    if (read_u64(ctx, old_off, &oldp) || read_u64(ctx, new_off, &newp) || !oldp)
        return 0;
    return emit_file(OP_RENAME, (const char *)oldp, (const char *)newp, 0, 1);
}

SEC("tracepoint/syscalls/sys_enter_rename")
int on_rename(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    return handle_rename(ctx, c->rename_old, c->rename_new);
}

SEC("tracepoint/syscalls/sys_enter_renameat")
int on_renameat(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    return handle_rename(ctx, c->renameat_old, c->renameat_new);
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int on_renameat2(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    return handle_rename(ctx, c->renameat2_old, c->renameat2_new);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int on_connect(void *ctx) {
    struct offsets *c = cfg();
    if (!c)
        return 0;
    u64 addr = 0, len = 0;
    if (read_u64(ctx, c->connect_addr, &addr) || !addr)
        return 0;
    read_u64(ctx, c->connect_len, &len);
    if (len < 8)
        return 0;
    u16 family = 0;
    if (bpf_probe_read_user(&family, sizeof(family), (void *)addr))
        return 0;
    // AF_INET = 2, AF_INET6 = 10. Unix sockets are not network destinations.
    if (family != 2 && family != 10)
        return 0;
    struct event *e = reserve(KIND_CONNECT);
    if (!e)
        return 0;
    e->family = family;
    e->proto = 6; // IPPROTO_TCP; UDP connect is recorded the same way and
                  // userspace labels the protocol from the socket when it can.
    if (family == 2 && len >= 8) {
        u8 raw[8];
        if (bpf_probe_read_user(raw, sizeof(raw), (void *)addr) == 0) {
            e->port = ((u16)raw[2] << 8) | raw[3];
            e->addr[0] = raw[4];
            e->addr[1] = raw[5];
            e->addr[2] = raw[6];
            e->addr[3] = raw[7];
        }
    } else if (family == 10 && len >= 24) {
        u8 raw[24];
        if (bpf_probe_read_user(raw, sizeof(raw), (void *)addr) == 0) {
            e->port = ((u16)raw[2] << 8) | raw[3];
            __builtin_memcpy(e->addr, raw + 8, 16);
        }
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}
