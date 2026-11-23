// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct window { __u64 start; __u64 deadline; __u32 map_id; __u32 reserved; };
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct window);
} active_window SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} selected_counts SEC(".maps");

SEC("tp_btf/xdp_cpumap_enqueue")
int BPF_PROG(count_drops, int map_id, unsigned int processed, unsigned int drops, int to_cpu)
{
    __u32 zero = 0;
    if (!drops)
        return 0;
    struct window *window = bpf_map_lookup_elem(&active_window, &zero);
    __u64 now = bpf_ktime_get_ns();
    if (!window || window->map_id != (__u32)map_id || !window->start || now < window->start || now >= window->deadline)
        return 0;
    __u64 *counter = bpf_map_lookup_elem(&selected_counts, &zero);
    if (counter)
        __sync_fetch_and_add(counter, (__u64)drops);
    return 0;
}
char LICENSE[] SEC("license") = "Dual MIT/GPL";
