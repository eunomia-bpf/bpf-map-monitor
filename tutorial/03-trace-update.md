# 03 · Trace a userspace update

Record a request to update a hash map and identify the process that submitted it. Use two terminals in the [extracted package or source checkout](../README.md#installation).

## Terminal A · Start the writer

```sh
sudo ./tutorial/run
```

The userspace process `map-lesson` loads the BPF socket filter and its hash map `lesson_values`. Leave it running. Copy the `MAP_ID=…` line it prints, including the number, and paste it into the shell in terminal B. Keep A's `DEMO_PID` visible so you can check the writer's identity.

## Terminal B · Start tracing before the write

Use a new filename for each recording. Run:

```sh
sudo bpf-map-monitor trace operations --map "$MAP_ID" --key-bytes 4 --duration 60s --save updates.jsonl
```

`--key-bytes 4` captures the complete four-byte key used by this application. Once B displays **READY**, type the following command into the **application in terminal A**:

```text
set 20
```

In B, look for an `update` from `map-lesson` with key `00000000`. A result of 0 means the update succeeded. Compare its PID with `DEMO_PID` from A. An event looks like this:

```text
+0.000711s  update  result 0  key 00000000  PID 4384  map-lesson
```

Once the event appears, press **Ctrl-C** in B to finish the recording, or wait for the minute to end. You can now filter the saved log or open it in the terminal interface:

```sh
sudo bpf-map-monitor report updates.jsonl --filter update
sudo bpf-map-monitor ui --from updates.jsonl
```

In the TUI, select the event and press **Enter** to inspect its key. Use **Esc** to return and **q** to quit. Type `quit` in A to close the application.

## What generates the event

When you type `set 20`, `map-lesson` calls libbpf with its open map descriptor, a four-byte key of zero, and the new value. The event records the userspace `bpf()` request and its result. The BPF socket filter reads the same map when it receives a packet. Writes performed directly through a BPF value pointer fall outside this syscall trace. [Userspace writer](demo/app.c) · [Socket filter](demo/filter.bpf.c)

```c
__u32 key = 0;
if (bpf_map_update_elem(fd, &key, &value, BPF_ANY))
    fail("update lesson_values");
```

[中文](03-trace-update.zh-CN.md) · [Previous: Watch a value](02-watch-value.md) · [Next: Find a short-lived map](04-short-lived-map.md)
