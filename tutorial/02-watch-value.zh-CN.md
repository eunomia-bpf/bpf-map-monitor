# 02 · 观察一个键的值如何变化

先读取哈希表中的一个条目，再持续观察它，亲手改一次值。先按说明[安装工具](../README.zh-CN.md#安装)，打开两个终端，都进入解压后的发行包目录或源码目录。

## 终端 A · 启动应用

```sh
sudo ./tutorial/run
```

保持应用运行。它的 BPF 套接字过滤器会读取哈希表 `lesson_values`。用户进程启动时把键 0 的值设为 10。如果沿用第一课已启动的应用，在它的输入提示处输入 `set 10` 即可恢复初始值。

## 终端 B · 读取并观察同一个键

把 A 打印的 `MAP_ID=…` 一行连同本次的实际数字复制到 B 的 shell 中执行。先读取一次当前值，再开始采样：

```sh
sudo bpf-map-monitor read --map "$MAP_ID" --key-hex 00000000
sudo bpf-map-monitor watch --map "$MAP_ID" --key-hex 00000000 --interval 500ms --duration 60s
```

`00000000` 是四字节的键 0 的十六进制表示。这个键的值占一字节。等 B 打印出第一条 `0x0a` 读数，再到**终端 A**，向等待输入的应用键入：

```text
set 20
```

B 随后应显示 `0x14`，也就是十进制的 20。下面是两条相邻读数的示例：

```text
2026-11-22T22:22:58.376287Z  present  0x0a
2026-11-22T22:22:58.876386Z  present  0x14
```

每行开头是监视器采样的时刻，这次写入发生在两次读取之间。看到两个值后可在 B 按 **Ctrl-C** 停止，也可以等一分钟自动结束。做完后在 A 输入 `quit`。

## 这几个字节是怎样写入的

应用在启动和收到 `set 20` 时都会调用下面的函数。键是一个 32 位整数，值是一个无符号字节。两次写入使用同一个键，更新的是它对应的值。[用户态源码](demo/app.c)

```c
static void set_value(int fd, __u8 value)
{
    __u32 key = 0;
    if (bpf_map_update_elem(fd, &key, &value, BPF_ANY))
        fail("update lesson_values");
}
```

[English](02-watch-value.md) · [上一课：找到一张 map](01-find-map.zh-CN.md) · [下一课：追踪一次更新](03-trace-update.zh-CN.md)
