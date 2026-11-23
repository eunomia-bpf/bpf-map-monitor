# 02 · Watch a value change

Read one hash-map entry, then watch it while you change it in another terminal. Use two terminals in the [extracted package or source checkout](../README.md#installation).

## Terminal A · Start the application

```sh
sudo ./tutorial/run
```

Leave the application running. Its socket filter uses the hash map `lesson_values`. The userspace process initializes key zero to 10. If you already have the application running from the first lesson, type `set 10` at its prompt to reset the entry.

## Terminal B · Read and watch the same key

Copy the `MAP_ID=…` line printed in A, including the actual number, and paste it into the shell in B. Read the current value once, then start sampling:

```sh
sudo bpf-map-monitor read --map "$MAP_ID" --key-hex 00000000
sudo bpf-map-monitor watch --map "$MAP_ID" --key-hex 00000000 --interval 500ms --duration 60s
```

`00000000` is the four-byte key zero written in hex. The value is a single byte. Wait for the first `0x0a` sample in B, then type this in **terminal A**, where the application is waiting for input:

```text
set 20
```

B should now show `0x14`, hexadecimal for decimal 20. For example, two consecutive samples can look like this:

```text
2026-11-22T22:22:58.376287Z  present  0x0a
2026-11-22T22:22:58.876386Z  present  0x14
```

Each time is when the monitor sampled the value. The write happened between those two readings. Press **Ctrl-C** in B once you have seen both values, or let the minute elapse. Type `quit` in A when finished.

## Where the bytes come from

The application executes the following function at startup and again when you type `set 20`. Its key is a 32-bit integer, and its value is an unsigned byte. The same key stays in the map while its value changes. [Application source](demo/app.c)

```c
static void set_value(int fd, __u8 value)
{
    __u32 key = 0;
    if (bpf_map_update_elem(fd, &key, &value, BPF_ANY))
        fail("update lesson_values");
}
```

[中文](02-watch-value.zh-CN.md) · [Previous: Find a map](01-find-map.md) · [Next: Trace an update](03-trace-update.md)
