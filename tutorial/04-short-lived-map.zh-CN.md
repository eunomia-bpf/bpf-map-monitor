# 04 · 从日志中找回短命 map

在临时数组的最后一个文件描述符关闭后，找回它的 map ID。方法是在数组出现之前开启全机生命周期日志。即使事先不知道 ID、实时清单也来不及刷新，仍有机会从日志中找到它。先按说明[安装工具](../README.zh-CN.md#安装)，打开两个终端，都进入解压后的发行包目录或源码目录。

## 终端 A · 启动应用

```sh
sudo ./tutorial/run
```

让应用保持等待输入。此时它已经加载套接字过滤器和哈希表。临时数组 `lesson_tmp` 会在你发出指令时才创建。

## 终端 B · 录制全机 map 生命周期

选一个新的文件名，启动日志：

```sh
sudo bpf-map-monitor trace lifecycle --duration 60s --save lifetime.jsonl
```

等 B 显示以 **READY** 开头的提示，再在**终端 A** 输入：

```text
temporary
```

应用创建一张数组，读取它的 ID 并关闭文件描述符，随后打印 `lesson_tmp ID=…`。等 B 显示同一 ID 的 `created` 和 `retiring` 两条事件后，按 **Ctrl-C** 结束录制，也可以等一分钟自动结束。按名称筛选已保存的日志：

```sh
sudo bpf-map-monitor report lifetime.jsonl --filter lesson_tmp
```

筛选后的报告中可以看到这张临时数组的两条事件。同一 ID 对应这张数组的两个时刻：创建，以及内核开始延后释放。

```text
+0.001039s   created  #796  lesson_tmp  array
+0.001104s   retiring  #796  lesson_tmp  array
```

把记录中的 ID 与 A 打印的 ID 核对。名称筛选只影响报告的显示范围。日志文件里还可能有这段时间内创建的其他 map 的生命周期事件。做完后在 A 输入 `quit`。

## 为什么这张 map 只存在很短的时间

应用创建的数组只有一个元素，键和值都占四字节。进程读出它的 ID 后立即关闭唯一的文件描述符。数组没有固定到路径上，也没有被其他 BPF 程序引用。[用户态源码](demo/app.c)

```c
union bpf_attr spec = { .map_type = BPF_MAP_TYPE_ARRAY, .key_size = 4, .value_size = 4,
                        .max_entries = 1, .map_name = "lesson_tmp" };
int tmp = syscall(__NR_bpf, BPF_MAP_CREATE, &spec, sizeof(spec));
if (tmp < 0)
    fail("create lesson_tmp");
unsigned int id = map_id(tmp);
close(tmp);
```

[English](04-short-lived-map.md) · [上一课：追踪一次更新](03-trace-update.zh-CN.md) · [使用手册](../docs/manual.zh-CN.md)
