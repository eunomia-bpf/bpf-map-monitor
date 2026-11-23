// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u8);
} lesson_values SEC(".maps");

/* This filter is attached only to the lesson's loopback UDP socket. */
SEC("socket")
int lesson_filter(struct __sk_buff *skb)
{
    __u32 key = 0;
    __u8 *value = bpf_map_lookup_elem(&lesson_values, &key);

    return value && *value ? skb->len : 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
