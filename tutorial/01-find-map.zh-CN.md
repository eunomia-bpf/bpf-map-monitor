# 01 · 找到一张 map，查看谁在使用它

从名字 `lesson_values` 开始，在实时清单中找到这张 map，再查哪个 BPF 程序直接引用它、哪个用户进程打开了它。先按说明[安装工具](../README.zh-CN.md#安装)，然后打开两个终端，都进入解压后的发行包目录或源码目录。

## 终端 A · 加载演示程序

```sh
sudo ./tutorial/run
```

脚本启动演示程序 `map-lesson`，请让它保持运行。发行包中已包含编译好的程序。从源码目录运行时，脚本会先编译它。演示程序加载一张哈希 map 和一个 BPF 套接字过滤器，把过滤器挂到自己的本地 UDP 套接字上，再发送一个数据报。终端会打印内核分配的 map ID 和进程自己的 PID。

## 终端 B · 找到 map

```sh
sudo bpf-map-monitor list --filter lesson_values
```

找到如下所示的行。每次运行的 ID 可能不同。如果有多张同名 map，用终端 A 的 ID 核对。

```text
 ID  Kernel name    Type  Referencing programs
774  lesson_values  hash                     1
```

把 A 打印的 `MAP_ID=…` 和 `DEMO_PID=…` 两行**连同本次的实际数字**复制到 B 的 shell 中执行，再查询关联关系。

```sh
sudo bpf-map-monitor relations --map "$MAP_ID"
sudo bpf-map-monitor relations --map "$MAP_ID" --kind process
sudo bpf-map-monitor relations --pid "$DEMO_PID"
```

第一条列出直接引用这张 map 的 BPF 程序 `lesson_filter`。第二条列出持有它的文件描述符的进程 `map-lesson`。第三条从该进程反查，结果中应能找到相同的 map ID。

也可以在交互界面完成这次查询：

```sh
sudo bpf-map-monitor ui
```

按 **/**，输入 `lesson_values`，按 **Enter** 确认筛选，用 **↑/↓** 选中对应 ID，再按 **Enter** 查看详情。在程序列表中找到 `lesson_filter`，按 **H** 查看持有这张 map 的进程。按两次 **Esc** 回到清单，再按 **q** 退出。做完后，在 A 输入 `quit` 结束演示程序。

## 程序实际加载了什么

这张哈希表最多存八个键。每个键占四字节，值占一字节。内核在程序加载时就记录了它对这张 map 的直接引用。发送数据报会触发下面的查找。如果键 0 的值存在且非零，过滤器就放行整个包。[BPF 源码](demo/filter.bpf.c)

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

用户进程通过 libbpf 打开并加载编译好的 BPF 对象，把键 0 的值设为 10，再调用 `attach_and_send`，用 `SO_ATTACH_BPF` 把过滤器挂到套接字上。进程一直持有 map 的文件描述符，直到退出。[用户态源码](demo/app.c)

```c
struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
if (!obj || libbpf_get_error(obj) || bpf_object__load(obj))
    fail("load the lesson BPF object");
```

```c
if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_BPF, &prog_fd, sizeof(prog_fd)))
    fail("attach lesson_filter");
```

[English](01-find-map.md) · [下一课：观察一个键的值](02-watch-value.zh-CN.md)
