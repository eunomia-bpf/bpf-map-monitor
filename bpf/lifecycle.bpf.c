// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
// Observe successful map-create syscalls and deferred free of those exact maps.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct bpf_map {
    enum bpf_map_type map_type;
    __u32 id, max_entries, key_size, value_size;
    char name[16];
    struct work_struct { unsigned long data; } work;
} __attribute__((preserve_access_index));

struct gate {
    __u64 start_ns, end_ns, calibration_tid;
};

struct event {
    __u64 time_ns;
    __u32 action, id, type, capacity, key_size, value_size, pid, tid;
    char name[16], comm[16];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct gate);
} settings SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} losses SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 18);
} objects SEC(".maps");

// index 0 counts events known to be lost; index 1 counts gaps with unknown size.
static __always_inline void missing(__u32 index)
{
    __u64 *count = bpf_map_lookup_elem(&losses, &index);
    if (count)
        __sync_fetch_and_add(count, 1);
}

struct inflight {
    __u64 object;
    __u32 ambiguous;
    struct event event;
};

struct held {
    struct bpf_map __kptr_untrusted *ref;
    __u32 id, ready;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __uint(map_flags, BPF_F_WRONLY);
    __type(key, __u64);
    __type(value, struct inflight);
} creating SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __uint(map_flags, BPF_F_WRONLY);
    __type(key, __u64);
    __type(value, struct held);
} identities SEC(".maps");

// The kernel's default %p formatter emits a salted, opaque hash on 64-bit
// hosts. Admit only its zero-extended 32-bit form; never persist a raw
// pointer, including on a kernel booted with no_hash_pointers. Collisions
// are resolved by comparing the kernel-redacted, non-owning __kptr below.
static __always_inline int object_token(struct bpf_map *map, __u64 *key)
{
    char text[17] = {};
    __u64 data = (__u64)map;
    if (bpf_snprintf(text, sizeof(text), "%p", &data, sizeof(data)) != sizeof(text))
        return -1;
#pragma clang loop unroll(full)
    for (int i = 0; i < 8; i++)
        if (text[i] != '0')
            return -1;
    __builtin_memcpy(key, &text[8], sizeof(*key));
    return 0;
}

static __always_inline int active(void)
{
    __u32 zero = 0;
    struct gate *g = bpf_map_lookup_elem(&settings, &zero);
    __u64 now = bpf_ktime_get_ns();
    return g && g->start_ns <= now && now < g->end_ns;
}

static __always_inline int metadata(struct bpf_map *map, struct event *e)
{
    return bpf_core_read(&e->type, sizeof(e->type), &map->map_type) ||
        bpf_core_read(&e->capacity, sizeof(e->capacity), &map->max_entries) ||
        bpf_core_read(&e->key_size, sizeof(e->key_size), &map->key_size) ||
        bpf_core_read(&e->value_size, sizeof(e->value_size), &map->value_size) ||
        bpf_core_read(e->name, sizeof(e->name), &map->name);
}

static __always_inline void emit(struct event *e, __u32 action)
{
    if (!active())
        return;
    __u64 task = bpf_get_current_pid_tgid();
    e->action = action;
    e->time_ns = bpf_ktime_get_ns();
    e->pid = task >> 32;
    e->tid = (__u32)task;
    if (bpf_get_current_comm(e->comm, sizeof(e->comm)) ||
        bpf_ringbuf_output(&objects, e, sizeof(*e), 0))
        missing(0);
}

struct trace_event_raw_sys_enter {
    unsigned long args[6];
} __attribute__((preserve_access_index));
struct trace_event_raw_sys_exit {
    long ret;
} __attribute__((preserve_access_index));

SEC("tracepoint/syscalls/sys_enter_bpf")
int create_enter(struct trace_event_raw_sys_enter *ctx)
{
    __u32 zero = 0;
    struct gate *g = bpf_map_lookup_elem(&settings, &zero);
    __u64 tid = bpf_get_current_pid_tgid();
    if (g && (!g->calibration_tid || (__u32)tid == g->calibration_tid) &&
        ctx->args[0] == BPF_MAP_CREATE && active()) {
        struct inflight pending = {};
        if (bpf_map_update_elem(&creating, &tid, &pending, BPF_ANY))
            missing(1);
    }
    return 0;
}

// Security checks the actual map being handed to the new FD. Copy metadata
// here while the creator holds the object, then wait for the syscall result.
SEC("fentry/security_bpf_map")
int fd_map(__u64 *ctx)
{
    __u64 tid = bpf_get_current_pid_tgid();
    struct inflight *pending = bpf_map_lookup_elem(&creating, &tid);
    if (!pending || pending->ambiguous)
        return 0;
    struct bpf_map *map = (struct bpf_map *)ctx[0];
    __u64 key = 0;
    if (!map || object_token(map, &key))
        return 0;
    __u32 id = 0;
    if (bpf_core_read(&id, sizeof(id), &map->id) || !id ||
        metadata(map, &pending->event))
        return 0;
    if (pending->event.id && pending->event.id != id) {
        struct held *previous = bpf_map_lookup_elem(&identities, &pending->object);
        if (previous && previous->id == pending->event.id)
            bpf_map_delete_elem(&identities, &pending->object);
        pending->ambiguous = 1;
        return 0;
    }
    pending->event.id = id;
    pending->object = key;
    struct held h = { .id = id };
    // A successful syscall handles a missing match in create_exit.
    bpf_map_update_elem(&identities, &key, &h, BPF_NOEXIST);
    struct held *entry = bpf_map_lookup_elem(&identities, &key);
    if (entry && entry->id == id)
        entry->ref = map;
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_bpf")
int create_exit(struct trace_event_raw_sys_exit *ctx)
{
    __u64 tid = bpf_get_current_pid_tgid();
    struct inflight *pending = bpf_map_lookup_elem(&creating, &tid);
    if (!pending)
        return 0;
    struct held *h = bpf_map_lookup_elem(&identities, &pending->object);
    if (ctx->ret >= 0) {
        if (pending->event.id && !pending->ambiguous) {
            if (h && h->id == pending->event.id)
                h->ready = 1;
            else
                missing(1);
            emit(&pending->event, 1);
        } else {
            missing(0);
            missing(1);
        }
    } else if (h && h->id == pending->event.id) {
        bpf_map_delete_elem(&identities, &pending->object);
    }
    bpf_map_delete_elem(&creating, &tid);
    return 0;
}

// The ID is already cleared at final deferred free. Use the previously
// confirmed identity for this exact kernel object, and forget it on free.
SEC("fentry/bpf_map_free_deferred")
int retired(__u64 *ctx)
{
    struct bpf_map *map = (struct bpf_map *)(ctx[0] - bpf_core_field_offset(struct bpf_map, work));
    __u64 key = 0;
    if (object_token(map, &key))
        return 0;
    struct held *h = bpf_map_lookup_elem(&identities, &key);
    if (!h || h->ref != map)
        return 0;
    struct event e = { .id = h->id };
    __u32 ready = h->ready;
    bpf_map_delete_elem(&identities, &key);
    if (ready) {
        if (metadata(map, &e))
            missing(0);
        else
            emit(&e, 2);
    }
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
