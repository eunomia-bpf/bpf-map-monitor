// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
/* Extra maps and lookups exist only for a predeclared completion-time series. */
#ifdef MAPMON_BUCKETS
struct interval_layout { __u64 width; __u32 count; __u32 reserved; };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, struct interval_layout);
} intervals SEC(".maps");
struct time_cell { __u32 index, op; __s32 result; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 4096);
    __type(key, struct time_cell); __type(value, __u64);
} time_counts SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 512);
    __type(key, __u32); __type(value, __u64);
} time_misses SEC(".maps");

static __always_inline void count_interval(__u64 now, __u64 start, __u32 op, __s32 result)
{
    __u32 zero = 0;
    struct interval_layout *layout = bpf_map_lookup_elem(&intervals, &zero);
    if (!layout || !layout->width) return;
    __u64 position = (now - start) / layout->width;
    if (position >= layout->count) return;
    __u32 index = position;
    struct time_cell key = { .index = index, .op = op, .result = result };
    __u64 *count = bpf_map_lookup_elem(&time_counts, &key);
    if (!count) {
        __u64 initial = 0;
        bpf_map_update_elem(&time_counts, &key, &initial, BPF_NOEXIST);
        count = bpf_map_lookup_elem(&time_counts, &key);
    }
    if (count) __sync_fetch_and_add(count, 1);
    else {
        __u64 *missed = bpf_map_lookup_elem(&time_misses, &index);
        if (missed) __sync_fetch_and_add(missed, 1);
    }
}
#else
#define count_interval(now, start, op, result) ((void)0)
#endif
