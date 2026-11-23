// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
// A test run reads the selected ring's producer/consumer distance without consuming it.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
} target_ring SEC(".maps");
SEC("xdp")
int ring_backlog(struct xdp_md *ctx)
{
    __u64 bytes = bpf_ringbuf_query(&target_ring, BPF_RB_AVAIL_DATA);
    __u64 capacity = bpf_ringbuf_query(&target_ring, BPF_RB_RING_SIZE);
    return bytes <= capacity ? (__u32)bytes : (__u32)-1;
}
char LICENSE[] SEC("license") = "Dual MIT/GPL";
