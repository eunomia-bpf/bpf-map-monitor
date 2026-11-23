# bpf-map-monitor 使用手册

[English](manual.md) · [安装](../README.zh-CN.md#安装) · [动手教程](../tutorial/01-find-map.zh-CN.md)

BPF map 是 Linux 内核中的对象，BPF 程序和用户进程可以通过它共享数据。要找一张 map，可以从交互清单开始。要在脚本中查询、测量、录制或比较 map，可以使用命令行。本手册对应当前源码。预编译包内附有该版本的手册。

**按任务查阅** · [状态检查](#状态检查) · [运行统计](#运行统计) · [事件追踪](#事件追踪) · [差异分析](#差异分析)

**按用法查阅** · [命令参考](#命令参考) · [保存与回放](#保存与回放) · [终端快捷键](#终端快捷键) · [运行环境与权限](#运行环境与权限)

## 调用方式

```text
bpf-map-monitor
bpf-map-monitor COMMAND [OPTIONS] [ARGUMENTS]
bpf-map-monitor COMMAND [SUBCOMMAND] --help
```

在运行 BPF 应用的 Linux 主机上，打开终端，运行 `sudo bpf-map-monitor`。首页列出当前账户可见的 map，选中一行后按 **Enter** 查看详情。脚本中用 `sudo bpf-map-monitor list` 获取一次清单。查询某项操作的参数时，写出完整命令，例如 `bpf-map-monitor trace operations --help`。

示例中的 `ID` 要换成清单里的 map 编号，`PID` 是用户进程号，`PATH` 是 BPF 文件系统中指向某张 map 的绝对路径，这样的路径称为 pin。示例中的 `$MAP_ID` 和 `$DEMO_PID` 使用[教程演示程序](../tutorial/01-find-map.zh-CN.md)打印的数值。查询现场对象需要相应权限。使用 `docs/assets/` 下随包样例的命令，可以在源码或发行包的根目录用普通账户运行。

## 状态检查

从清单中选一张 map，可以查出哪些程序引用它、哪些进程打开了它，也可以读取其中一个条目。map ID 是内核给本机对象分配的编号。多张 map 可以同名。

### 查找 map 和引用它的程序

在解压后的目录或仓库根目录运行以下命令，搜索随包提供的清单。输出的最后两行是表头和匹配到的 map。

```sh
bpf-map-monitor list --from docs/assets/inventory.json --filter scratch
```

```text
ID  Kernel name  Type  Referencing programs
41  scratch      hash                     1
```

用 ID 41 查询直接引用这张 map 的程序。

```sh
bpf-map-monitor relations --from docs/assets/inventory.json --map 41
```

```text
Map #41   scratch   Direct program references
Program #77  classify  sched_cls
Coverage complete   2 listed programs
```

这份清单共列出两个 BPF 程序，其中只有 `classify` 直接引用 41 号 map。如果扫描不完整，`≥N` 表示已确认至少有 N 个程序直接引用该 map，`?` 表示数量未知。

运行 `sudo bpf-map-monitor list` 查看本机的实时清单。用 `--filter TEXT` 搜索，或用 `--type TYPE` 筛选指定类型。按 `--sort programs` 排序时，引用程序最多的 map 排在前面。其他排序字段有 `id`、`name`、`type` 和 `capacity`。在终端界面中，按 **/** 筛选，按 **z** 排序，按 **Enter** 查看所选 map 的详情。

内核中的 map 名称最长为 15 字节。如果不同 ID 显示相同的名称，可以运行 `sudo bpf-map-monitor ui --pin-dir /sys/fs/bpf`，将目录换成应用实际存放 pin 的目录。pin 是 BPF 文件系统中指向 map 并持有其引用的路径。如果内核名称为空或长度正好达到 15 字节，且核实的 pin 路径只有一种文件名，清单可以显示该文件名。详情保留内核名称和已核实的路径。

### 查询进程或 pin 的关联

[第一课](../tutorial/01-find-map.zh-CN.md)中的演示程序会打印 `MAP_ID` 和 `DEMO_PID` 的赋值语句。保持演示程序运行，将这两行复制到第二个终端，再执行以下命令。

```sh
sudo bpf-map-monitor relations --map "$MAP_ID"
sudo bpf-map-monitor relations --map "$MAP_ID" --kind process
sudo bpf-map-monitor relations --pid "$DEMO_PID"
```

第一条列出元数据中直接引用这张 map 的 BPF 程序。第二条列出当前权限下可见、持有该 map 文件描述符的进程。第三条从指定进程出发，查它持有哪些 map 的文件描述符。即使 map 当前闲置，这些关联也可以存在。已知 pin 的绝对路径时，用 `relations --pin PATH` 查它指向的 map。要确定哪个进程实际提交过更新，请参阅[事件追踪](#事件追踪)。

### 读取和持续观察一个条目

演示程序使用哈希 map，键 0 的编码是四个零字节。以下命令先列出几个键，再读取键 0，最后连续采样十秒。

```sh
sudo bpf-map-monitor keys --map "$MAP_ID" --limit 4
sudo bpf-map-monitor read --map "$MAP_ID" --key-hex 00000000
sudo bpf-map-monitor watch --map "$MAP_ID" --key-hex 00000000 --interval 500ms --duration 10s
```

演示程序将初值设为 `0x0a`（十进制 10）。采样期间在演示终端输入 `set 20`，后续样本中就能看到 `0x14`。两次采样之间发生的变化可能被漏过。在实时清单或 map 详情中，按 **l** 浏览哈希键。按 **v** 读取一次，按 **W** 连续观察，两种操作都会提示输入键或数组下标。[观察一个键的值](../tutorial/02-watch-value.zh-CN.md)

| map 类型 | 读取方式 |
|---|---|
| 普通哈希、LRU 哈希及其每 CPU 类型 | 将 `keys` 列出的完整键传给 `--key-hex`。一次遍历按内核访问顺序列出不同的键。遍历期间应用可以继续插入或删除条目。 |
| 普通数组、每 CPU 数组 | 用 `--index 0` 读取第一个数组元素。每 CPU 类型会返回每个可能的 CPU 对应的值。 |
| `prog_array`、`array_of_maps`、`hash_of_maps` | 数组按下标读取。`hash_of_maps` 可用 `keys` 列出键，再把完整的键传给 `read`。结果是条目引用的 BPF 程序 ID 或内层 map ID。 |
| LPM 前缀树、环形缓冲区、队列、栈 | 监视器可查看 LPM 前缀树的元数据。查询最长匹配前缀时使用原生工具 `bpftool map lookup`。对内核环形缓冲区，用 `stats occupancy` 测量待消费的字节数。监视器将队列中的记录留给应用消费。 |

`keys` 默认最多返回 8 个键，可以用 `--limit` 调高至 64 个。点读时键最长 512 字节，整个值缓冲区最多为 64 KiB，每 CPU 类型还须计入所有 CPU 的对齐空间。

键不存在或引用槽为空时，结果为 `absent`。读取失败时，结果为 `unavailable`，并给出错误原因。持续观察期间，监视器一直持有同一张 map 的文件描述符。已知 pin 时可用 `--pin PATH` 指定对象，同时给出 `--map ID` 可以核对该路径实际打开的对象。

### 检查写入限制

运行 `sudo bpf-map-monitor access --map "$MAP_ID"` 查看创建 map 时设置的标志，以及用户空间写入是否已被冻结。例如，`BPF_F_RDONLY_PROG` 表示 BPF 程序只能读取值。冻结 map 会限制用户空间的常规更新和删除。要查看进程打开某个文件描述符时使用的访问模式，运行 `relations --map "$MAP_ID" --kind process`。

## 运行统计

占用量回答 map 当前存了多少数据，操作计数回答一个时段内完成了多少次调用。应用自行保存的计数器还可以衡量包数、字节数等业务指标，具体含义由应用定义。

### 测量占用量

```sh
sudo bpf-map-monitor stats occupancy --map "$MAP_ID" --interval 1s --duration 10s
```

对普通哈希和 LRU 哈希，每个样本给出当时已占用的键数。每 CPU 哈希中的同一个键只计一次。将这个数与创建 map 时配置的容量比较，即可了解剩余空间。对内核环形缓冲区 `ringbuf`，同一条命令给出待消费字节数，包含记录头和对齐填充。采样可能错过两次读数之间的峰值。要数一次限步遍历实际遇到了多少个不同的键，使用 `maps count-keys ID`。并发插入或删除会影响结果。

### 统计请求和失败次数

```sh
sudo bpf-map-monitor stats operations --map "$MAP_ID" --duration 10s --bucket 500ms
```

这条命令将已完成的用户空间 `bpf()` 请求按完成时间归入每个 500 毫秒的区间，再按操作和返回码计数。一次批量请求计一次。文本和 JSON 报告可以用 `--failures` 只保留负返回码。省略 `--bucket` 可查看整个时段的总数。查询返回失败，有时只是因为键不存在。

对于普通 `hash`，加上 `--source hash-endpoints` 可以统计指定内核查询、更新和删除函数的返回次数。BPF 程序也可能调用这些函数。嵌套的内核函数可能分别计入同一次查询，因此应逐行解读每个函数的计数。统计模式只保留计数，探针仍会在所覆盖的调用上执行。

### 统计 CPU map 入队丢包

选择一张 `cpumap`，把以下命令中的 `CPU_MAP_ID` 换成它的 ID。

```sh
sudo bpf-map-monitor stats drops --map CPU_MAP_ID --interval 1s --duration 10s
```

这个指标统计观测时段内，数据包进入这张 map 的 CPU 队列时被丢弃的数量。已经入队、后来在下游程序中被丢弃的数据包不计入此处。

### 计算应用计数器的增长速率

假设应用用数组下标 0 保存累计收包数，格式为小端无符号 64 位整数。把 `COUNTER_MAP_ID` 换成该数组的 ID。

```sh
sudo bpf-map-monitor stats counter --map COUNTER_MAP_ID --index 0 --as u64le --unit packets --interval 1s --duration 10s
```

第一次读数作为基准，后续读数给出相邻采样之间的增量和每秒包数。如果计数器是结构体中的字段，用 `--offset` 指定其字节偏移。对于每 CPU 的值，监视器先算每个 CPU 的增量，再求和。读数下降可能表示计数器已重置或发生回绕，此时该区间的总速率为未知。

## 事件追踪

先开启录制，等到出现 `READY` 再触发要观察的活动。录制文件会记录观测来源、能够覆盖的操作和录制时段。

### 查找提交更新的用户进程

```sh
sudo bpf-map-monitor trace operations --map "$MAP_ID" --key-bytes 4 --duration 10s --save updates.jsonl
```

在演示终端输入 `set 20`。录制可捕获已完成的更新请求，包括进程名称、PID、返回码以及键的前四个字节（若能取得）。即使写回相同的值，更新请求也可能成功。用普通账户运行以下命令，可以从随包示例中找出两次更新。

```sh
bpf-map-monitor report docs/assets/activity.jsonl --filter update
```

```text
+3.486992s   update  PID 2392  dae   return 0   key 0x00000000
+4.232962s   update  PID 2392  dae   return 0   key 0x00000000
```

示例中的两次更新都由进程 `dae`（PID 2392）提交。筛选条件只作用于事件行，汇总中仍包含整个时段的 4 次查询和 2 次更新。

这个来源只覆盖到达已启用内核探针的用户空间请求。BPF 辅助函数调用、BPF 程序通过值指针写入、用户空间通过内存映射写入，以及内核淘汰条目，都在此来源的观测范围之外。报告分别列出已保留的事件、达到保留上限后省略的事件、已检测到的丢失，以及对象或调用跟踪中的缺口。录制缺少结束记录时，最终总数未知。[追踪一次用户空间更新](../tutorial/03-trace-update.zh-CN.md)

### 找回短命 map

```sh
sudo bpf-map-monitor trace lifecycle --duration 30s --save lifetime.jsonl
```

出现 `READY` 后，在演示终端输入 `temporary`。录制结束后运行 `sudo bpf-map-monitor report lifetime.jsonl --filter lesson_tmp`，按 map ID 配对 `created` 和 `retiring` 两行。前者表示用户空间成功创建了一张 map，后者表示内核开始延迟释放本次录制中观察到创建的那张 map。事先无需知道 map ID。实时清单中即使一行也没有，也可以按 **r** 开始录制。[找回短命 map](../tutorial/04-short-lived-map.zh-CN.md)

### 查明外层数组的某个元素换成了哪张内层 map

选择一张 `array_of_maps`，把 `OUTER_MAP_ID` 换成它的 ID。

```sh
sudo bpf-map-monitor trace replacements --map OUTER_MAP_ID --index 0 --duration 10s
```

每条事件对应外层数组下标 0 处的引用。应用更新或删除这个元素时，录制会尽可能给出原先和随后引用的内层 map ID。应用也可以再次写入同一张内层 map 的引用。修改内层 map 中的条目属于另一种操作。并发更新时，调用完成的先后顺序可能与引用实际替换的顺序不同。

## 差异分析

要比较应用重载前后的对象，保存两份清单再比较。要判断一个键在两个时点读到的值是否一致，对同一张 map 连续读取两次。用于比较的清单须来自同一台主机、同一次启动和同一挂载命名空间，且前一次采集结束后才开始下一次。

### 比较两份清单

```sh
sudo bpf-map-monitor list --save before.json
# 运行或重载应用后，再获取第二份清单。
sudo bpf-map-monitor list --save after.json
sudo bpf-map-monitor diff inventory before.json after.json
```

结果列出新出现或不再可见的 ID，以及元数据和程序直接引用关系的变化。JSON 报告还按 map 类型统计差异。如果某次扫描不完整，没有列出的 map 可能仍然存在。要观察在两轮扫描间创建又释放的 map，请使用[生命周期追踪](#找回短命-map)。

### 比较一个键的两次读数

```sh
sudo bpf-map-monitor diff value --map "$MAP_ID" --key-hex 00000000 --interval 1s --save pair.json
sudo bpf-map-monitor diff value --from pair.json
```

两次读取使用同一个已打开的 map 文件描述符。比较结果指出键是否在两次读取之间出现、消失，或两次读到的字节是否不同。对于每 CPU 的 map，还会列出读数变化的 CPU。即使两次读数相同，中间也可能发生写入，包括先改为另一个值又改回原值。

### 核对重载前后同一条 pin 路径

将 `PIN` 设为应用所用 pin 的绝对路径，两次采集都显式指定这个路径。

```sh
sudo bpf-map-monitor list --include-pin "$PIN" --save pin-before.json
# 重载应用。
sudo bpf-map-monitor list --include-pin "$PIN" --save pin-after.json
sudo bpf-map-monitor diff bindings pin-before.json pin-after.json --pin "$PIN"
```

报告给出每次采集时通过该路径打开的对象 ID。要核对重载前后的 BPF 程序是否引用了相应对象，加上 `--before-program OLD_ID --after-program NEW_ID`。如果两次得到不同的 map ID，说明该路径指向了不同的对象。两次得到相同 ID 时，期间 map 的内容仍可能发生变化。

## 命令参考

下表中的命令接在 `bpf-map-monitor` 之后。`TARGET` 表示 `--map ID` 或 `--pin PATH`，`ENTRY` 表示 `--index N` 或 `--key-hex HEX`。在具体命令后面加 `--help` 可查看完整选项。

| 命令格式 | 结果 |
|---|---|
| `ui` 或 `ui --from FILE` | 打开实时清单或已保存的结果。 |
| `list [--save FILE]` 或 `list --from FILE` | 输出一份实时或已保存的清单。用 `--filter TEXT` 或 `--type TYPE` 筛选显示的行。 |
| `relations --map ID [--kind program]`、`relations --map ID --kind process`、`relations --pid PID`、`relations --pin PATH` | 分别查直接引用 map 的程序、持有 map 的进程、指定进程持有的 map、固定路径指向的 map。查询历史时用 `--from FILE` 指定对应的清单或文件描述符扫描结果。 |
| `access TARGET`、`keys TARGET [--limit N]` | 查看访问限制，或列出指定数量以内的哈希键。 |
| `read TARGET ENTRY`、`watch TARGET ENTRY [--duration TIME]` | 读取条目当前值，或对同一条目连续采样。 |
| `stats occupancy TARGET`、`stats drops TARGET`、`stats operations TARGET` | 分别测量占用、CPU map 入队丢包数或操作次数。读取同类测量文件时，将 `TARGET` 换成 `--from FILE`。 |
| `stats counter TARGET ENTRY --as ENCODING --unit UNIT`、`stats counter --from FILE` | 计算字段增量和速率。值内部字段需加 `--offset BYTES`。若保存读数时没有指定字段，回放时须补上字段定义。 |
| `trace operations TARGET`、`trace lifecycle`、`trace replacements TARGET --index N` | 分别录制用户态请求、主机上 map 的创建与释放、外层数组的指定槽指向的内层 map 的变化。用 `--duration TIME` 设置时长，`--save FILE` 保存记录。 |
| `diff inventory BEFORE AFTER`、`diff bindings BEFORE AFTER --pin PATH` | 比较两份清单的差异，或核对固定路径在两份清单里各自指向的 map。 |
| `diff value TARGET ENTRY [--interval TIME]` 或 `diff value --from FILE` | 比较两次现场读数，或回放一对已保存的读数。 |
| `report FILE [--filter TEXT]` | 输出保存的清单或录制结果。 |

### `maps` 子命令

下列命令接在 `bpf-map-monitor maps` 之后。每条命令的帮助都列出了位置参数和选项。

| 命令 | 用法 |
|---|---|
| `monitor` | 用 `--interval SECONDS` 设置刷新间隔，也可以浏览多份已保存的清单，或用 `--once` 只输出一次。 |
| `capture`、`list` | 用 `capture --out FILE` 保存实时清单。用 `list FILE --programs` 查看清单中的程序及其引用的 map ID。用 `list FILE --program ID` 列出指定 BPF 程序引用的 map。 |
| `inspect`、`compare` | 从一份清单检查某张 map，或对照两份清单。用 `--map ID` 选对象，或用 `--pin` 选择采集时记录的固定路径。加 `--html NEW_FILE` 可导出结果。 |
| `source`、`sources` | `source FILE maps` 显示文件中 map 扫描的状态和原始输出。其他来源名包括 `programs`、`program_refs`、`pin`、`pin_read` 和 `pin_directory`。`sources` 说明内置观测来源各自能采集哪些数据。 |
| `explore` | 在终端打开保存的清单，或用 `explore FILE --out NEW.html` 导出可独立打开的 HTML 浏览器页面。 |
| `holders` | 用 `holders --all --out FILE` 扫描本机可见进程，保存它们持有的 map 文件描述符。之后可用 `holders --from FILE --pid PID` 按进程查询。 |
| `keys`、`count-keys`、`sample-key`、`access` | 分别用于列键、统计有步数上限的遍历中遇到的不同哈希键、读取指定键、检查访问限制。`sample-key ID --key-hex HEX --after SECONDS` 可对同一键读两次。 |
| `occupancy`、`stats` | 用 `occupancy ID --samples N` 按指定次数对哈希 map 的键数采样；用 `stats ID` 统计选定来源能观测到的操作。 |
| `trace`、`operations` | 用 `trace ID` 录制用户态请求或内层 map 替换。用 `operations FILE --find TEXT` 搜索已有的操作记录。 |
| `record`、`history` | 用 `record lifecycle --out FILE` 记录本机 map 的创建与释放，再用 `history FILE --name TEXT` 筛选事件。 |

### 输出格式和退出状态

顶层命令默认输出文本。支持 `--format json` 的命令可以输出结构化结果，支持 `--format jsonl` 的命令可以每行输出一个 JSON 对象。事件追踪可以实时输出 JSON Lines。要把整次录制作为一个 JSON 报告读取，先保存录制，再运行 `report FILE --format json`。

命令成功时退出状态为 0。检查覆盖情况的命令遇到数据不完整或无法取得结果时，可以输出报告并返回 1。需要确认覆盖范围时，应读取结果中的状态和覆盖字段。参数或执行出错时返回 2，诊断信息写到标准错误。用 **Ctrl-C** 中断实时事件追踪时，程序会结束录制，通常返回 130。

## 保存与回放

每次保存时使用新的文件名。录制文件默认仅创建它的账户可读，因此用 `sudo` 录制的文件可能也需要用 `sudo` 打开。回放本身只需要文件读取权限。

| 文件 | 如何生成 | 如何打开 |
|---|---|---|
| 单次清单（JSON） | `list --save FILE`。即使屏幕上设置了筛选，文件也会保存本轮观测到的所有 map。 | `list --from FILE`、`ui --from FILE` 或 `diff inventory BEFORE AFTER` |
| 清单会话（JSON） | 在清单中按 **s** 保存保留的快照、所选对象和筛选条件。实时会话最多保留 24 份快照，总量上限为 32 MiB。 | `ui --from FILE` 打开会话并恢复当时的选择。 |
| 进程文件描述符扫描（JSON） | `maps holders --all --out FILE` | `relations --pid PID --from FILE` |
| 单键的两次读数（JSON） | `diff value --map ID --index 0 --save FILE` | `diff value --from FILE` |
| 连续采样或事件追踪（JSON Lines） | 在 `watch`、`stats` 或 `trace` 命令后加 `--save FILE`。 | `report FILE` 或 `ui --from FILE` |

录制文件缺少结束记录时，仍可查看已经保留的样本或事件，最终丢失数可能未知。分享报告时保留原文件，可以复查采集时间、观测来源和覆盖情况。

要把清单做成可单独打开的网页，可运行 `bpf-map-monitor maps explore docs/assets/inventory.json --out inventory.html`，然后用浏览器打开生成的文件。

默认清单使用 v5 格式，指定 `--pin-dir` 时使用 v6。本版本可读取 v1 至 v6 清单。

## 终端快捷键

| 界面 | 操作 |
|---|---|
| 清单 | **↑/↓** 选择 map，**Enter** 打开详情。**/** 按名称、pin 路径、ID 或 `type:TYPE` 筛选。**T** 选择类型，**z** 选择排序字段，**R** 反向排序。 |
| 实时清单 | **空格**暂停或恢复刷新。**r** 打开本机 map 创建与释放的录制入口。**p** 按 PID 查进程持有的 map。 |
| 选中的 map | **A** 列出当前 map 可执行的操作。**l** 浏览键，**v** 读条目，**W** 持续观察该条目。**H** 查持有它的文件描述符的进程，**w** 打开录制选项。 |
| 清单历史 | **[** 和 **]** 切换样本，**t** 选择样本，**f** 跟随最新样本。**h** 查看所选 map 的历史。**s** 保存会话，**o** 打开文件。 |
| 测量或录制 | **空格**定格画面，后台继续采集。**Enter** 查看选中行的详情。**i** 查看录制来源的覆盖范围，**x** 停止采集，**s** 保存已结束的结果。 |
| 导航 | 在清单中按 **?** 查看快捷键。**Esc** 返回上一层，在最外层按 **q** 退出。 |

## 运行环境与权限

实时采集在 Linux 上运行，清单默认用程序自带的 libbpf 枚举。指定 `--backend bpftool` 时调用系统安装的 bpftool。指定 `--backend auto` 时，如果能在 `PATH` 中找到可执行的 bpftool，就调用它，否则使用内置读取器。

运行实时命令的账户需要有权查看目标对象。进程持有关系取自当前可访问的 `/proc` 文件描述符信息。pin 路径在当前挂载命名空间中解析。有权打开某一个 pin 的账户，仍可能受到全机枚举权限的限制。如果清单为空或结果不完整，先运行 `list --save scan.json` 保存一次扫描。用 `maps source scan.json maps` 查看 map 枚举结果。如果缺的是程序引用，则用 `maps source scan.json programs` 查看程序枚举结果。

事件追踪和通过内核统计哈希键数还需要内核提供 BTF 类型信息，支持对应的挂载点，并允许加载和挂载探针。实时检查期间，工具可能一直持有 map 的文件描述符，使这张 map 延后释放。设置环境变量 `NO_COLOR` 可关闭终端界面的颜色。
