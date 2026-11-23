# 03 · 追踪一次用户态更新

录下对一张哈希 map 的更新请求，查清哪个进程发起了它。先按说明[安装工具](../README.zh-CN.md#安装)，打开两个终端，都进入解压后的发行包目录或源码目录。

## 终端 A · 启动写入进程

```sh
sudo ./tutorial/run
```

用户进程 `map-lesson` 会加载 BPF 套接字过滤器和它使用的哈希表 `lesson_values`。保持进程运行，把它打印的 `MAP_ID=…` 一行连同实际数字复制到终端 B 的 shell 中执行。保留 A 中的 `DEMO_PID`，稍后用来核对写入进程。

## 终端 B · 在写入前开启追踪

每次录制请使用新的文件名。运行：

```sh
sudo bpf-map-monitor trace operations --map "$MAP_ID" --key-bytes 4 --duration 60s --save updates.jsonl
```

`--key-bytes 4` 会记录这个应用使用的完整四字节键。等 B 显示 **READY** 后，切到**终端 A 中的应用**，输入：

```text
set 20
```

回到 B，找到 `map-lesson` 对键 `00000000` 发起的 `update` 事件。返回值为 0 表示更新成功。把这行的 PID 与 A 打印的 `DEMO_PID` 核对。示例如下：

```text
+0.000711s  update  result 0  key 00000000  PID 4384  map-lesson
```

看到事件后可在 B 按 **Ctrl-C** 结束录制，也可以等一分钟自动结束。现在可以筛选已保存的日志，或用交互界面打开它：

```sh
sudo bpf-map-monitor report updates.jsonl --filter update
sudo bpf-map-monitor ui --from updates.jsonl
```

在交互界面选中事件，按 **Enter** 查看请求使用的键。按 **Esc** 返回，按 **q** 退出。做完后在 A 输入 `quit` 结束应用。

## 这条事件怎样产生

收到 `set 20` 时，`map-lesson` 调用 libbpf，传入打开 map 的文件描述符、四字节的键 0 和新值。录下的事件对应这个用户进程发起的 `bpf()` 请求及其返回结果。BPF 套接字过滤器在收包时读取同一张表。BPF 程序如果直接通过指针改值，这种写入不会产生上述系统调用事件。[用户态写入代码](demo/app.c) · [套接字过滤器](demo/filter.bpf.c)

```c
__u32 key = 0;
if (bpf_map_update_elem(fd, &key, &value, BPF_ANY))
    fail("update lesson_values");
```

[English](03-trace-update.md) · [上一课：观察一个键的值](02-watch-value.zh-CN.md) · [下一课：找回短命 map](04-short-lived-map.zh-CN.md)
