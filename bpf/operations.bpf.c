// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
// Correlate completed userspace requests with the map at its syscall dispatch.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <stddef.h>
#include "time_buckets.h"

struct bpf_map { __u32 id; } __attribute__((preserve_access_index));
struct trace_event_raw_sys_enter { unsigned long args[6]; } __attribute__((preserve_access_index));
struct trace_event_raw_sys_exit { long ret; } __attribute__((preserve_access_index));

struct gate {
    __u64 start, deadline;
    __u32 target, key_bytes, mode, success_limit, failure_limit, calibration_tid, consume;
};
struct event {
    __u64 time_ns, dispatch_ns;
    __u32 cmd, id, pid, tid;
    __s32 result;
    __u32 key_len, requested, returned, batch_fields, pad;
    char comm[16];
    __u8 key[16];
};
struct pending {
    __u64 epoch, user_attr;
    struct event event;
};
struct bucket { __u32 cmd; __s32 result; };
enum { OUTPUT_DROPS, TRACK_GAPS, STATS_DROPS, OMITTED, DELETE_STACK_MISSES, CONSUME_STACK_MISSES,
       SUCCESS_SEEN, FAILURE_SEEN, N_METRICS };
enum { STATS, EVENTS, CALIBRATION };

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, struct gate);
} settings SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
    __type(key, __u64); __type(value, struct pending);
} calls SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 512);
    __type(key, struct bucket); __type(value, __u64);
} totals SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, N_METRICS);
    __type(key, __u32); __type(value, __u64);
} metrics SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 18);
} records SEC(".maps");
/* Compare complete kernel stacks in-kernel. No stack addresses enter the log. */
struct {
    __uint(type, BPF_MAP_TYPE_STACK_TRACE); __uint(max_entries, 64);
    __uint(key_size, sizeof(__u32)); __uint(value_size, 24 * sizeof(__u64));
} proof_stacks SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 2);
    __type(key, __u32); __type(value, __u32);
} proofs SEC(".maps");
struct proof_frames { __u64 frames[24]; };
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, struct proof_frames);
} proof_scratch SEC(".maps");

static __always_inline __u64 increment(__u32 index)
{
    __u64 *v = bpf_map_lookup_elem(&metrics, &index);
    return v ? __sync_fetch_and_add(v, 1) : ~0ULL;
}
static __always_inline struct gate *active(__u64 now)
{
    __u32 zero = 0;
    struct gate *g = bpf_map_lookup_elem(&settings, &zero);
    return g && g->start && g->start <= now && now < g->deadline ? g : 0;
}
SEC("tracepoint/syscalls/sys_enter_bpf")
int op_enter(struct trace_event_raw_sys_enter *ctx)
{
    __u32 cmd = ctx->args[0];
    if (cmd != BPF_MAP_LOOKUP_ELEM && cmd != BPF_MAP_UPDATE_ELEM && cmd != BPF_MAP_DELETE_ELEM &&
        cmd != BPF_MAP_UPDATE_BATCH && cmd != BPF_MAP_DELETE_BATCH && cmd != BPF_MAP_LOOKUP_AND_DELETE_ELEM)
        return 0;
    struct gate *g = active(bpf_ktime_get_ns());
    if (!g || (cmd == BPF_MAP_LOOKUP_AND_DELETE_ELEM && !g->consume)) return 0;
    __u64 tid = bpf_get_current_pid_tgid();
    if (g->mode == CALIBRATION && (__u32)tid != g->calibration_tid)
        return 0;
    struct pending p = { .epoch = g->start, .user_attr = ctx->args[1] };
    p.event.cmd = cmd;
    if (bpf_map_update_elem(&calls, &tid, &p, BPF_ANY))
        increment(TRACK_GAPS);
    return 0;
}
static __always_inline int dispatch(__u32 cmd, struct bpf_map *map, void *key,
                                    const union bpf_attr *attr, void *proof_ctx)
{
    __u64 now = bpf_ktime_get_ns();
    struct gate *g = active(now);
    if (!g || !map) return 0;
    __u32 mid = 0;
    if (bpf_core_read(&mid, sizeof(mid), &map->id)) {
        increment(TRACK_GAPS);
        return 0;
    }
    if (mid != g->target) return 0;
    __u64 task = bpf_get_current_pid_tgid();
    struct pending *p = bpf_map_lookup_elem(&calls, &task);
    if (!p || p->epoch != g->start || p->event.cmd != cmd) return 0;
    if (proof_ctx) {
        __u32 slot = cmd == BPF_MAP_LOOKUP_AND_DELETE_ELEM, zero = 0;
        __u32 metric = slot ? CONSUME_STACK_MISSES : DELETE_STACK_MISSES;
        __u32 *proof = bpf_map_lookup_elem(&proofs, &slot);
        long stack = bpf_get_stackid(proof_ctx, &proof_stacks, 0);
        if (stack < 0 || !proof) {
            increment(metric);
            return 0;
        }
        if (g->mode == CALIBRATION && !*proof) {
            struct proof_frames *scratch = bpf_map_lookup_elem(&proof_scratch, &zero);
            if (!scratch) return 0;
            long size = bpf_get_stack(proof_ctx, scratch, sizeof(*scratch), 0);
            if (size <= 0 || size >= sizeof(*scratch)) return 0;
            *proof = stack + 1;
        }
        if (*proof != (__u32)stack + 1) {
            increment(metric);
            return 0;
        }
    }
    p->event.id = mid;
    p->event.dispatch_ns = now;
    if (g->mode == STATS) return 0;
    if (attr) {
        if (!bpf_probe_read_kernel(&p->event.requested, 4, &attr->batch.count))
            p->event.batch_fields = 1;
    } else if (key) {
        __u32 len = g->key_bytes;
        if (len > sizeof(p->event.key)) return 0;
#pragma clang loop unroll(full)
        for (int i = 0; i < 16; i++) {
            if (i >= len) break;
            if (bpf_probe_read_kernel(&p->event.key[i], 1, (char *)key + i)) return 0;
        }
        p->event.key_len = len;
    }
    return 0;
}
SEC("fentry/bpf_map_copy_value")
int dispatched_lookup(__u64 *ctx)
{
    return dispatch(BPF_MAP_LOOKUP_ELEM, (void *)ctx[0], (void *)ctx[1], 0, 0);
}
SEC("fentry/bpf_map_update_value")
int dispatched_update(__u64 *ctx)
{
    return dispatch(BPF_MAP_UPDATE_ELEM, (void *)ctx[0], (void *)ctx[2], 0, 0);
}
SEC("fentry/htab_map_delete_elem")
int dispatched_delete(__u64 *ctx)
{
    return dispatch(BPF_MAP_DELETE_ELEM, (void *)ctx[0], (void *)ctx[1], 0, ctx);
}
/* A queue and a stack have no key. ctx[1] is an output value and must
 * never be passed as a key or read by the observer. */
SEC("fentry/htab_map_lookup_and_delete_elem")
int consume_hash(__u64 *ctx)
{
    return dispatch(BPF_MAP_LOOKUP_AND_DELETE_ELEM, (void *)ctx[0], (void *)ctx[1], 0, ctx);
}
SEC("fentry/queue_map_pop_elem")
int consume_queue(__u64 *ctx)
{
    return dispatch(BPF_MAP_LOOKUP_AND_DELETE_ELEM, (void *)ctx[0], 0, 0, ctx);
}
SEC("fentry/stack_map_pop_elem")
int consume_stack(__u64 *ctx)
{
    return dispatch(BPF_MAP_LOOKUP_AND_DELETE_ELEM, (void *)ctx[0], 0, 0, ctx);
}
SEC("fentry/generic_map_update_batch")
int dispatched_updates(__u64 *ctx)
{
    return dispatch(BPF_MAP_UPDATE_BATCH, (void *)ctx[0], 0, (void *)ctx[2], 0);
}
SEC("fentry/generic_map_delete_batch")
int dispatched_deletes(__u64 *ctx)
{
    return dispatch(BPF_MAP_DELETE_BATCH, (void *)ctx[0], 0, (void *)ctx[1], 0);
}
static __always_inline void count_result(struct event *e)
{
    struct bucket key = {.cmd = e->cmd, .result = e->result};
    __u64 *count = bpf_map_lookup_elem(&totals, &key);
    if (!count) {
        __u64 initial = 0;
        bpf_map_update_elem(&totals, &key, &initial, BPF_NOEXIST);
        count = bpf_map_lookup_elem(&totals, &key);
    }
    if (count) __sync_fetch_and_add(count, 1);
    else increment(STATS_DROPS);
}
SEC("tracepoint/syscalls/sys_exit_bpf")
int op_exit(struct trace_event_raw_sys_exit *ctx)
{
    __u64 task = bpf_get_current_pid_tgid();
    struct pending *p = bpf_map_lookup_elem(&calls, &task);
    if (!p) return 0;
    __u64 now = bpf_ktime_get_ns();
    struct gate *g = active(now);
    if (g && g->start == p->epoch && p->event.id == g->target && p->event.dispatch_ns) {
        struct event *e = &p->event;
        e->result = ctx->ret;
        if (g->mode != CALIBRATION) {
            count_result(e);
            count_interval(now, p->epoch, e->cmd, e->result);
        }
        if (g->mode != STATS) {
            __u64 ticket = 0;
            __u32 limit = e->result < 0 ? g->failure_limit : g->success_limit;
            if (g->mode != CALIBRATION)
                ticket = increment(e->result < 0 ? FAILURE_SEEN : SUCCESS_SEEN);
            if (ticket >= limit) {
                increment(OMITTED);
            } else {
                e->time_ns = now;
                e->pid = task >> 32; e->tid = (__u32)task;
                bpf_get_current_comm(e->comm, sizeof(e->comm));
                if (e->batch_fields && e->result != -14 &&
                    !bpf_probe_read_user(&e->returned, 4,
                        (void *)(p->user_attr + offsetof(union bpf_attr, batch.count))))
                    e->batch_fields |= 2;
                if (bpf_ringbuf_output(&records, e, sizeof(*e), 0)) increment(OUTPUT_DROPS);
            }
        }
    }
    bpf_map_delete_elem(&calls, &task);
    return 0;
}
char LICENSE[] SEC("license") = "Dual MIT/GPL";
