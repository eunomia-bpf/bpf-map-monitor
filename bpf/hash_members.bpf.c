// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
// Report one selected map's kernel-maintained element count from a map iterator.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct bpf_map {
    __u32 id;
    __s64 *elem_count;
} __attribute__((preserve_access_index));

struct bpf_iter_meta {
    struct seq_file *seq;
} __attribute__((preserve_access_index));

struct bpf_iter__bpf_map {
    struct bpf_iter_meta *meta;
    struct bpf_map *map;
} __attribute__((preserve_access_index));

extern __s64 bpf_map_sum_elem_count(const struct bpf_map *map) __ksym;

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1);
    __type(key, __u32); __type(value, __u32);
} selection SEC(".maps");

struct measurement {
    __u32 id;
    __u32 has_count;
    __s64 entries;
};

SEC("iter/bpf_map")
int hash_members(struct bpf_iter__bpf_map *ctx)
{
    struct bpf_map *map = ctx->map;

    __u32 zero = 0;
    __u32 *selected = bpf_map_lookup_elem(&selection, &zero);
    if (map && selected && map->id == *selected) {
        struct measurement sample = { .id = map->id };
        if (map->elem_count) {
            sample.has_count = 1;
            sample.entries = bpf_map_sum_elem_count(map);
        }
        bpf_seq_write(ctx->meta->seq, &sample, sizeof(sample));
    }
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
