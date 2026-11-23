# 01 · Find a map and see who uses it

Start with a name, `lesson_values`. Use the live inventory to find the map, then identify the BPF program that references it and the userspace process that holds it open. Open two terminals in the [extracted package or source checkout](../README.md#installation).

## Terminal A · Load the demo

```sh
sudo ./tutorial/run
```

Leave `map-lesson` running. The launcher uses the compiled demo in the release archive and builds it when run from source. The process loads a hash map and a BPF socket filter, attaches the filter to its own local UDP socket, and sends one datagram through it. It prints the kernel map ID and its own PID.

## Terminal B · Find the map

```sh
sudo bpf-map-monitor list --filter lesson_values
```

Look for a row like this. IDs vary between runs. If several maps share the name, match the ID against terminal A.

```text
 ID  Kernel name    Type  Referencing programs
774  lesson_values  hash                     1
```

Copy the two assignments `MAP_ID=…` and `DEMO_PID=…` **with their actual numbers** from A and paste them into the shell in B. Use the first two commands to query the map, then use the third to look up the process:

```sh
sudo bpf-map-monitor relations --map "$MAP_ID"
sudo bpf-map-monitor relations --map "$MAP_ID" --kind process
sudo bpf-map-monitor relations --pid "$DEMO_PID"
```

The first query lists `lesson_filter` as a direct program reference. The second lists `map-lesson` with an open file descriptor. The third starts from that process and should return the same map ID.

For the interactive route, run:

```sh
sudo bpf-map-monitor ui
```

Press **/**, type `lesson_values`, press **Enter** to apply the filter, then use **↑/↓** to select the matching ID and press **Enter** to inspect it. Find `lesson_filter` in the program list. Press **H** to see the process holding the map. Return with **Esc**, then **Esc** again, and press **q** in the inventory. Type `quit` in A when finished.

## What the demo loads

The map holds up to eight four-byte keys, each with a one-byte value. On receipt of the datagram, the filter looks up key zero. If the value exists and is nonzero, it lets the whole packet through. The kernel records the program’s reference to this map at load time. Sending the datagram exercises the lookup. [BPF source](demo/filter.bpf.c)

```c
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u8);
} lesson_values SEC(".maps");
```

```c
__u32 key = 0;
__u8 *value = bpf_map_lookup_elem(&lesson_values, &key);

return value && *value ? skb->len : 0;
```

The userspace process opens and loads the compiled BPF object through libbpf. It initializes key zero to 10 and calls `attach_and_send`, which attaches the filter using `SO_ATTACH_BPF`. The process keeps the map descriptor open until it exits. [Application source](demo/app.c)

```c
struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
if (!obj || libbpf_get_error(obj) || bpf_object__load(obj))
    fail("load the lesson BPF object");
```

```c
if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_BPF, &prog_fd, sizeof(prog_fd)))
    fail("attach lesson_filter");
```

[中文](01-find-map.zh-CN.md) · [Next: Watch a value](02-watch-value.md)
