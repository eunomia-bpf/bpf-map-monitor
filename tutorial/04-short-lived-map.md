# 04 · Find a map that has already disappeared

Recover the ID of a temporary array after its last file descriptor has closed. Start a host-wide lifecycle log before the array exists. You can do this without knowing its ID or catching it in the live inventory. Use two terminals in the [extracted package or source checkout](../README.md#installation).

## Terminal A · Start the application

```sh
sudo ./tutorial/run
```

Leave the application waiting for input. At this point its socket filter and hash map are loaded. The temporary array `lesson_tmp` will be created only when you request it.

## Terminal B · Record the host's map lifecycle

Choose a new filename and start the log:

```sh
sudo bpf-map-monitor trace lifecycle --duration 60s --save lifetime.jsonl
```

Wait for the line starting with **READY**. Now type this in **terminal A**:

```text
temporary
```

The application creates one array, reads its ID and closes it. It prints `lesson_tmp ID=…` after closing the descriptor. Wait for both `created` and `retiring` for that ID in B. Press **Ctrl-C** in B to end the recording, or let the minute elapse. Filter the saved log by name:

```sh
sudo bpf-map-monitor report lifetime.jsonl --filter lesson_tmp
```

The filtered report shows two events for the temporary array. The same ID identifies the array at creation and when the kernel began its deferred release.

```text
+0.001039s   created  #796  lesson_tmp  array
+0.001104s   retiring  #796  lesson_tmp  array
```

Compare your recorded ID with the one printed in A. The filter applies when reading the report. The file can also contain lifecycle events for other maps created during that window. Type `quit` in A to finish.

## What creates the short lifetime

The application creates a one-element array with four-byte keys and values, reads its ID, and closes its only descriptor. It never pins the array or attaches a program that references it. [Application source](demo/app.c)

```c
union bpf_attr spec = { .map_type = BPF_MAP_TYPE_ARRAY, .key_size = 4, .value_size = 4,
                        .max_entries = 1, .map_name = "lesson_tmp" };
int tmp = syscall(__NR_bpf, BPF_MAP_CREATE, &spec, sizeof(spec));
if (tmp < 0)
    fail("create lesson_tmp");
unsigned int id = map_id(tmp);
close(tmp);
```

[中文](04-short-lived-map.zh-CN.md) · [Previous: Trace an update](03-trace-update.md) · [User manual](../docs/manual.md)
