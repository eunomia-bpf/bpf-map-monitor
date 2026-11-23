// SPDX-License-Identifier: GPL-2.0-only
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct bpf_map { __u32 id; } __attribute__((preserve_access_index));
struct selection { __u64 start, deadline; __u32 id, slot; __u64 emit_before; };
struct publication {
    __u64 task, enter_ns, return_ns;
    __u32 outer, slot, op, new_id, old_id;
    __s32 result;
    __u32 faults, nested;
    char comm[16];
};
enum { STARTED, FINISHED, RING_LOSS, TRACKING_GAPS, READ_ERRORS, OMITTED, METRIC_COUNT };

struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
         __type(key, __u32); __type(value, struct selection); } settings SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
         __type(key, __u64); __type(value, struct publication); } active SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 262144); } records SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, METRIC_COUNT);
         __type(key, __u32); __type(value, __u64); } metrics SEC(".maps");

static __always_inline void bump(__u32 key)
{
    __u64 *count = bpf_map_lookup_elem(&metrics, &key);
    if (count)
        __sync_fetch_and_add(count, 1);
}

static __always_inline int enter(struct bpf_map *map, void *key, __u32 op)
{
    __u64 task = bpf_get_current_pid_tgid();
    struct publication *parent = bpf_map_lookup_elem(&active, &task);
    if (parent) {
        // Even an unselected nested call can resolve or release an inner object.
        // Discard identities for the enclosing call and ignore nested returns.
        parent->nested++;
        parent->faults++;
        bump(TRACKING_GAPS);
        return 0;
    }
    __u32 zero = 0, id = 0, slot = 0;
    struct selection *s = bpf_map_lookup_elem(&settings, &zero);
    __u64 now = bpf_ktime_get_ns();
    if (!s || !s->start || now < s->start || now >= s->deadline)
        return 0;
    if (bpf_core_read(&id, sizeof(id), &map->id)) {
        bump(READ_ERRORS);
        return 0;
    }
    if (id != s->id)
        return 0;
    if (bpf_probe_read_kernel(&slot, sizeof(slot), key)) {
        bump(READ_ERRORS);
        return 0;
    }
    if (slot != s->slot)
        return 0;
    struct publication event = {.task=task, .enter_ns=now, .outer=id, .slot=slot, .op=op};
    bpf_get_current_comm(event.comm, sizeof(event.comm));
    if (bpf_map_update_elem(&active, &task, &event, BPF_NOEXIST))
        bump(TRACKING_GAPS);
    else
        bump(STARTED);
    return 0;
}

static __always_inline int object(struct bpf_map *outer, struct bpf_map *inner, int is_new)
{
    __u64 task = bpf_get_current_pid_tgid();
    struct publication *e = bpf_map_lookup_elem(&active, &task);
    if (!e || e->nested || !inner || (__u64)inner >= (__u64)-4095)
        return 0;
    __u32 id = 0;
    if (bpf_core_read(&id, sizeof(id), &outer->id))
        goto unreadable;
    if (id != e->outer)
        return 0;
    if (bpf_core_read(&id, sizeof(id), &inner->id) || !id)
        goto unreadable;
    if ((is_new && e->new_id) || (!is_new && e->old_id)) {
        e->faults++;
        bump(TRACKING_GAPS);
        return 0;
    }
    if (is_new)
        e->new_id = id;
    else
        e->old_id = id;
    return 0;
unreadable:
    e->faults++;
    bump(READ_ERRORS);
    return 0;
}

static __always_inline int finish(struct bpf_map *outer, __u32 op, __s32 result)
{
    __u64 task = bpf_get_current_pid_tgid();
    struct publication *e = bpf_map_lookup_elem(&active, &task);
    if (!e)
        return 0;
    if (e->nested) {
        e->nested--;
        return 0;
    }
    __u32 zero = 0, id = 0;
    struct selection *s = bpf_map_lookup_elem(&settings, &zero);
    if (!s || !s->deadline)
        return 0;
    if (bpf_core_read(&id, sizeof(id), &outer->id) || e->op != op || id != e->outer) {
        bump(TRACKING_GAPS);
        bpf_map_delete_elem(&active, &task);
        return 0;
    }
    e->return_ns = bpf_ktime_get_ns();
    e->result = result;
    __u32 finished = FINISHED;
    __u64 *count = bpf_map_lookup_elem(&metrics, &finished);
    if (!count)
        return 0;
    // Reserve one event attempt for this completion, across all CPUs.
    // Continue counting after the window's detail budget has been spent.
    if (__sync_fetch_and_add(count, 1) >= s->emit_before)
        bump(OMITTED);
    else if (bpf_ringbuf_output(&records, e, sizeof(*e), 0))
        bump(RING_LOSS);
    bpf_map_delete_elem(&active, &task);
    return 0;
}

SEC("fentry/bpf_fd_array_map_update_elem") int slot_update_in(__u64 *ctx) {
    return enter((void *)ctx[0], (void *)ctx[2], 1);
}
SEC("fexit/bpf_fd_array_map_update_elem") int slot_update_out(__u64 *ctx) {
    return finish((void *)ctx[0], 1, (__s32)ctx[5]);
}
SEC("fentry/fd_array_map_delete_elem") int slot_delete_in(__u64 *ctx) {
    return enter((void *)ctx[0], (void *)ctx[1], 2);
}
SEC("fexit/fd_array_map_delete_elem") int slot_delete_out(__u64 *ctx) {
    return finish((void *)ctx[0], 2, (__s32)ctx[2]);
}
SEC("fexit/bpf_map_fd_get_ptr") int slot_resolve(__u64 *ctx) {
    return object((void *)ctx[0], (void *)ctx[3], 1);
}
SEC("fentry/bpf_map_fd_put_ptr") int slot_release(__u64 *ctx) {
    return object((void *)ctx[0], (void *)ctx[1], 0);
}
char LICENSE[] SEC("license") = "GPL";
