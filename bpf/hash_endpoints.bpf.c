// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
// Count hash backend results on return. Never export a lookup pointer.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "time_buckets.h"

struct bpf_map { __u32 id; } __attribute__((preserve_access_index));
struct gate { __u64 start, deadline; __u32 target, phase; };
// Each lookup function gets its own found/missing buckets. Never add them.
struct counters { __u64 values[4 + 2 * 4096]; };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, struct gate);
} window SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 4);
    __type(key, __u32); __type(value, struct counters);
} buckets SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 4);
    __type(key, __u32); __type(value, __u64);
} gaps SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4);
    __type(key, __u32); __type(value, __u32);
} private_check SEC(".maps");

static __always_inline void miss(__u32 phase) {
    __u64 *value = bpf_map_lookup_elem(&gaps, &phase);
    if (value) __sync_fetch_and_add(value, 1);
}
static __always_inline int count(struct bpf_map *map, __u32 op, __s32 result) {
    __u32 zero = 0;
    struct gate *g = bpf_map_lookup_elem(&window, &zero);
    if (!g || !g->start) return 0;
    __u64 now = bpf_ktime_get_ns();
    __u64 start = g->start;
    if (!start || now < start || now >= g->deadline) return 0;
    __u32 id;
    if (bpf_core_read(&id, sizeof(id), &map->id)) { miss(g->phase); return 0; }
    if (id != g->target) return 0;
    __u32 phase = g->phase;
    struct counters *totals = bpf_map_lookup_elem(&buckets, &phase);
    __u32 idx;
    if (op == 1 || op == 4) {
        idx = (op == 1 ? 0 : 8194) + (result != 0);
    } else {
        if (result > 0 || result < -4095) { miss(phase); return 0; }
        idx = (op == 2 ? 2 : 4098) + (__u32)(-result);
    }
    if (!totals || idx >= 8196) {
        miss(phase);
        return 0;
    }
    __sync_fetch_and_add(&totals->values[idx], 1);
#ifdef MAPMON_BUCKETS
    if (phase == 3) count_interval(now, start, idx, 0);
#endif
    return 0;
}
SEC("fexit/__htab_map_lookup_elem")
int hash_search(__u64 *ctx) { return count((void *)ctx[0], 1, ctx[2] != 0); }
SEC("fexit/htab_map_lookup_elem")
int hash_wrapper(__u64 *ctx) { return count((void *)ctx[0], 4, ctx[2] != 0); }
SEC("fexit/htab_map_update_elem")
int hash_update(__u64 *ctx) { return count((void *)ctx[0], 2, (__s32)ctx[4]); }
SEC("fexit/htab_map_delete_elem")
int hash_delete(__u64 *ctx) { return count((void *)ctx[0], 3, (__s32)ctx[2]); }

// Runs only via BPF_PROG_TEST_RUN. Validates real program dispatch on this kernel.
SEC("socket")
int check_endpoints(struct __sk_buff *skb) {
    __u32 key = 19, value = 37;
    if (bpf_map_lookup_elem(&private_check, &key)) return 0;
    if (bpf_map_update_elem(&private_check, &key, &value, BPF_NOEXIST)) return 0;
    if (!bpf_map_update_elem(&private_check, &key, &value, BPF_NOEXIST)) return 0;
    volatile __u32 *slot = bpf_map_lookup_elem(&private_check, &key);
    if (!slot || *slot != 37) return 0;
    *slot = 91;
    if (bpf_map_delete_elem(&private_check, &key)) return 0;
    if (!bpf_map_delete_elem(&private_check, &key)) return 0;
    return 1;
}
char LICENSE[] SEC("license") = "Dual MIT/GPL";
