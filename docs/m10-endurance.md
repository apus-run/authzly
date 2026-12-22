# M10.6 稳定性、双机恢复和容量规划

## 验收结论

六项指定检查通过。30 分钟高负载和三轮双虚拟机切换通过。[全天测试](#day-result)跑完 2,880 窗，逐窗、全表与逐租户审计复核通过，但有四窗 P99 超过 500 ms，另有一窗吞吐低于 48 请求/秒。测试按原定标准返回失败。不要据此承诺生产持续吞吐、物理机容灾时间或零丢失。

## 适用范围

本轮保留服务端接口、存储、角色继承兼容开关和部署配置。验收沿用三进程 [scale-test](../scripts/cluster/scale_test.go)、双机 [dr-test](../scripts/cluster/dr.py) 和一条离线[容量命令](../scripts/capacity/main.go)。测试只操作专用临时数据。容量工具不访问任何数据库。

- 稳定性测试用生产模式、异步审计、独立 PostgreSQL 和 Redis。三进程分别为两个事件驱动节点和一个严格节点。读取租户的 110,600 条策略、并发发布及结束后的 32 层角色链与万条通配规则沿用 [M10.5](m10-capacity.md)。每实例缓存 16 租户、115,000 条记录，最多并发重建两份快照。
- 故障演练用强制审计和同步复制，单独检验已确认的数据。允许与拒绝都要通过决策校验，意外错误不能计作拒绝成功。只有明确停库期间要求两个请求都收到 5xx，连接超时也不算通过。
- 两项测试共用真实服务代码。持续测试测量异步路径的负载，双机测试测量同步路径的恢复。两者不可直接换算。

## 复测

按 [README](../README.md) 准备本机集群依赖，另需 ps 和 df。默认长跑工作目录为 `bin/.soak-data`，可用 `SOAK_DIR=/绝对路径` 指向独立磁盘。测试期间保持主机唤醒，不要执行 `make clean` 或清理工作目录。正常退出会删除本轮临时数据库。保留日志、参数、硬件和退出码。

```sh
# 旧入口默认只做突发和边界检查
make scale-test

# 先小规模验证门限与可用空间
make soak-test SOAK=2m > pilot.log 2>&1 &&
  go run ./scripts/capacity -min-duration=2m < pilot.log

# 持续 30 分钟高负载
make soak-test SOAK=30m SCALE_INTERVAL=20ms SCALE_MIN_RPS=650 SCALE_MAX_P99=250ms > high.log 2>&1 &&
  go run ./scripts/capacity -min-duration=30m < high.log

# 持续 24 小时，另加预热、窗口间对账和末尾验证时间
make soak-test > day.log 2>&1 &&
  go run ./scripts/capacity -min-duration=24h -dps=1000 -days=7 -pg-budget=64 < day.log
```

| 参数 | soak-test 默认值 | 口径 |
| --- | ---: | --- |
| SOAK | 24h | 约 30 秒一窗，最多 24 小时 |
| SCALE_INTERVAL | 250ms | 16 个同步工作协程各自的节拍，范围 1–500 ms |
| SCALE_MIN_RPS | 48 | 每个持续窗口的实收请求数除以窗口耗时和实际采样间隔中的较大值 |
| SCALE_MAX_P99 | 500ms | 任一持续窗口的端到端 P99 上限 |
| SCALE_MAX_RSS_MIB | 768 | 任一实例的窗口间 RSS 上限，含突发 |
| SCALE_MIN_FREE_MIB | 4096 | 临时目录所在文件系统的剩余空间下限 |
| SCALE_READ_NODES | 3 | 持续读取节点可选 2 或 3，预热和突发固定 3 |

这些是本机验收参数，并非业务承诺。固定节拍的慢请求会降低发压速率，因而必须同时看吞吐下限。短尾窗可能少发一轮，严格门限下建议使用 30 秒整数倍。原 `make scale-test` 仍默认 0s 和 100ms，未显式提供的四个门限关闭。调整节拍时一并调整最低请求速率。每个窗口之间才检查磁盘，预热或单窗写入仍可能耗尽空间，运行前应按最大速率检查。

### 窗口对账

[采样实现](../scripts/cluster/soak_test.go)停止发压后最多等 5 秒，按租户统计尚未核对的决策行。第一窗包括三节点各八次预热。每个批量请求按八项计，发布租户按实际收敛探针次数计。数据库可能按不同顺序提交，只有各租户条数全部相符才推进游标。终场全表核对、租户审计分页核对和发布操作核对保留。对账检查数量，无法识别同租户等量替换。双机演练另做逐行比较。

每窗八次交替发布，检查返回版本、效果及两秒收敛期限。每个读请求还核对命中策略。结果、审计差额、丢弃计数、内存或磁盘门限任何一项失败都会中断测试。时延或吞吐未达标时记录该窗并继续采样，结束时任一窗口未达标都判失败。诊断时查看最后一行 `scale_sample` 和失败前的发布日志，先区分未达到发压速率、审计排空慢、RSS 增幅和连接紧张。日志时间字段单位为纳秒，RSS 为 KiB。

[吞吐计算](../scripts/internal/soak/sample.go)取本窗发压耗时 Elapsed 和前后两次结束采样的实际时间差 WallInterval 中的较大值。这样包含上一窗对账等待和可能未计入单调时钟的主机休眠，系统时钟回拨也不会抬高吞吐。原始 elapsed 日志仍只描述发压阶段。离线命令的 min_rps 和在线门限共用同一算法。旧样本缺少 WallInterval 时沿用 Elapsed，无法独立证明主机没有休眠。累计发压时间仍只统计各窗 Elapsed。进程资源仅是窗口间采样，不覆盖首读和构建峰值。

### 读节点对照

Apple M4 Pro，darwin/arm64，Go 1.27.3，本机 PostgreSQL 18.4、Redis 8.2.3。两次测试均用 16 个工作协程、20 ms 节拍、60 秒持续阶段。第二种分配保留一个严格和一个事件驱动节点承担读流量。第三个节点保持运行，仍做收敛检查。观察在移走一份读取能力后是否还能承受目标流量，进程断电与网络故障另验。

```sh
for n in 3 2; do
  make scale-test SOAK=1m SCALE_INTERVAL=20ms SCALE_READ_NODES=$n SCALE_MIN_RPS=650 SCALE_MAX_P99=250ms SCALE_MAX_RSS_MIB=768 > "read-$n.log" 2>&1 || exit 1
done
```

| 读取节点 | 持续请求 | 持续决策 | 最低窗口请求/秒 | 最高窗口 P99 | 最大单进程 RSS | 最多数据库客户端 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [3](m10-endurance-data/three.txt) | 47,952 | 78,465 | 798.92 | 6.20 ms | 265,424 KiB | 21 |
| [2](m10-endurance-data/two.txt) | 47,952 | 78,472 | 798.91 | 6.68 ms | 283,536 KiB | 25 |

两组均无决策错误、审计缺口或超限。每组仅两窗，部分运行时间重叠，未做饱和度或显著性推断。目标业务应先给出峰值、撤权时限和尾延迟，再用真实负载复核移除一个实例后的余量。

### 30 分钟高负载

[完整记录](m10-endurance-data/high.txt)按上述高负载命令执行。60 个持续窗口共 1,438,325 次 HTTP 请求、2,353,624 项决策，窗口最低 797.28 请求/秒，最高 P99 为 8.814 ms。期间未出现决策错误或审计丢弃。计入 24 次预热、7,859 项突发决策和 488 次收敛探针，累计核对 2,361,995 条决策审计，另确认 488 条发布操作。最长一次窗口间对账耗时 131.434 ms。

三个进程 RSS 相对突发结束时分别增加 2,528、3,296、2,256 KiB，数据库客户端最多 21 个。平均新增审计行占 225.55 B，全库 WAL 折合 367.49 B/行。可用 `go run ./scripts/capacity -min-duration=30m -max-growth-mib=128 -pg-budget=64 < docs/m10-endurance-data/high.txt` 复核。运行期间与另一组低速长跑共享宿主机，数据库和服务进程独立。

### 全天验收与失败诊断

第一次 24 小时尝试在第 242 个持续窗口中止。[故障片段](m10-endurance-data/failed-window.txt)显示前 241 窗累计核对 760,681 行，随后 16 个工作协程收到 503，应用凭据查询失败。该次没有通过全天验收，不能与重跑累加。该返回值表示应用查询依赖失败，凭据过期则应返回 401。原始子进程日志路径读不到内容，无法从现有记录锁定底层错误。

为降低临时目录被清理的风险，`make soak-test` 现在把测试数据库与工作文件放在独立目录。只在该目标中设置 TMPDIR，保留原有短跑及其他测试的默认行为。失败时输出节点 PID、窗口号、请求序号和独立凭据表查询结果。通过已打开的描述符读取各子进程日志末尾 2 KiB，报告文件消失或读取失败。以 P99 超限验证了这条诊断路径。授权失败仍然中断长跑，不重试、跳过或重置计数。

第二次在第 73 窗触发[临时盘下限](m10-endurance-data/disk-gate.txt)，剩余 4,095 MiB，低于 4,096 MiB。凭据表探针正常。此轮按失败处理。宿主机其他工作负载也会改变可用空间，不能将整机空间差额算作审计写入量。

### 独立 Linux 内存盘复测

为保留 4 GiB 余量并隔离共享磁盘波动，另用 OrbStack 单个无外网的 Linux/arm64 容器运行同一个集群测试二进制。容器内临时数据置于 8 GiB tmpfs。使用 PostgreSQL 16.16 和 Redis 7.4.12，镜像版本与主机短跑不同。此配置可检验长时间运行时的进程、应用层数据一致性和资源趋势，不能衡量物理盘持久性、刷盘延迟或跨主机恢复。

第一轮 Linux 运行在第 749 窗超出[延迟门限](m10-endurance-data/latency-gate.txt)。此前 748 窗 P99 最高 427.73 ms，该窗 P99 达 595.91 ms，超过 500 ms。到该窗已核对 2,347,298 行决策审计。同期出现应用表、属性表、版本读和审计写慢查询，宿主机 12 个逻辑 CPU，退出后一分钟平均负载为 74.40。没有足够证据判定单一原因。保留该失败，后续按原门限统计所有超限窗口，不用全程平均值替代窗口验收。

重跑时观测到宿主机休眠。第 1,112 窗与第 1,113 窗的 Docker 时间戳相差 5,597.06 秒，容器内计时只有 74.24 秒。该窗完成 1,200 个请求，原口径 16.16 请求/秒，按时间戳复算约 0.21 请求/秒，两者均低于 48 的门限。此次长跑沿用启动时的二进制。后续修订增加 WallInterval 并覆盖休眠、时钟回拨和旧日志的单元测试。累计 24 小时的窗口计划不能证明 24 小时无中断。

[修订版两分钟复测](m10-endurance-data/wall.txt)通过，四个持续窗口共 7,616 个请求、12,460 项决策，计入窗口间隔后最低 63.16 请求/秒，最高窗口 P99 为 9.319 ms。另确认 1 ns 的负例会标记两个超限窗口，完成末尾审计与角色校验后以失败退出。

以下命令需本机已有对应架构的 Debian 镜像，Docker 与 Go 的目标架构一致。测试不挂载宿主机数据库。保留生成的日志并在退出后清理本轮构建目录。

```sh
set -eu
mkdir -p bin
run=$(mktemp -d "$PWD/bin/day.XXXXXX")
mkdir -p "$run/bin" "$run/scripts/cluster"
cp -R migrations "$run/"
export GOOS=linux GOARCH=arm64 CGO_ENABLED=0
go build -trimpath -ldflags='-s -w' -o "$run/bin/" ./cmd/server ./cmd/migrate ./cmd/bootstrap-admin
go test -c -tags=integration -trimpath -ldflags='-s -w' -o "$run/bin/cluster.test" ./scripts/cluster
docker run --rm --pull=never --network none redis:7 cat /usr/local/bin/redis-server > "$run/bin/redis-server"
chmod 755 "$run" "$run/bin/redis-server"
docker run --rm --pull=never --network none --init --user postgres --read-only \
  --tmpfs /tmp:rw,nosuid,nodev,size=8g,mode=1777 --shm-size=256m \
  --mount "type=bind,source=$run,target=/work,readonly" -w /work/scripts/cluster \
  -e AUTHZLY_TEST_BIN=/work/bin -e AUTHZLY_SCALE_DURATION=24h -e AUTHZLY_SCALE_INTERVAL=250ms \
  -e SCALE_MIN_RPS=48 -e SCALE_MAX_P99=500ms -e SCALE_MAX_RSS_MIB=768 -e SCALE_MIN_FREE_MIB=4096 \
  --entrypoint /bin/sh postgres:16 -ec 'export PATH=/work/bin:$PATH; exec cluster.test -test.v -test.timeout=26h -test.run "^TestScaleCluster$"' > day-linux.log 2>&1
unset GOOS GOARCH CGO_ENABLED
go run ./scripts/capacity -min-duration=24h -pg-budget=64 < day-linux.log
```

<a id="day-result"></a>
### 全天计划最终结果

[带 UTC 时间戳的窗口与复核记录](m10-endurance-data/day.txt.gz)取自同一个容器实例，保留突发、全部持续窗口、超限记录、最终对账和失败结果。中途监控连接重建后从容器重新读取日志，并比对中断前内容。窗口序号 0 至 2,880 无重复或缺失，未拼接不同测试。突发结束到最后一窗相隔 25 小时 33 分 43 秒，包含休眠间隙。测试二进制退出码为 1。失败样本只用于诊断，容量规划采用通过的独立样本。

- 持续阶段 5,481,961 个 HTTP 请求、8,970,453 项决策。加上 24 次预热、7,859 项突发决策和 23,205 次收敛探针，共核对 9,001,541 条决策审计。每个窗口的累计行数均与各项之和相符。另确认 23,048 条发布操作，最后深层角色检查的 4 条决策独立核对。
- 第 61、337、375、427 窗的 P99 依次为 648.34、823.26、691.40、1,095.18 ms。第 1,113 窗低于吞吐下限。以相邻 Docker 时间戳复算，仍只有这一窗吞吐未达标。所有超限均保留，未降低标准或排除异常时段。
- 最长窗口间对账 227.00 ms，数据库客户端采样最多 21 个。突发后最大单进程 RSS 为 212,604 KiB。末窗分别为 143,536、148,904、146,580 KiB。按 720 窗分组观察，后段没有持续显著增加的迹象，采样不排除瞬时开销或其他负载下的增长。

| 持续窗口 | 各窗 P99 的中位数 | 各窗 P99 的最大值 | 三个进程各自的 RSS 中位数（KiB） |
| --- | ---: | ---: | --- |
| 1–720 | 6.88 ms | 1,095.18 ms | 142,910 / 148,396 / 146,418 |
| 721–1,440 | 8.86 ms | 26.06 ms | 143,444 / 148,412 / 146,616 |
| 1,441–2,160 | 11.36 ms | 18.73 ms | 143,520 / 148,432 / 146,632 |
| 2,161–2,880 | 10.22 ms | 20.91 ms | 143,468 / 148,692 / 146,576 |

复核失败窗口及终场核对可执行以下命令。

```sh
gzip -dc docs/m10-endurance-data/day.txt.gz | grep -E 'missed service budget|confirmed |Should be zero|FAIL'
```

生产验收应在不会休眠的独占机器上保持相同门限，采集每个异常窗口的调度等待、连接池等待和数据库慢查询，再决定是否需要调整服务。当前数据不足以把长尾归因于授权引擎、数据库或宿主机中的某一项。跨物理主机和真实磁盘的演练仍待验证。

## 容量估算

```sh
go run ./scripts/capacity -min-duration=1m -dps=1000 -days=7 -headroom=30 \
  -replicas=3 -surge=1 -pool=16 -pg-budget=64 < docs/m10-endurance-data/three.txt
```

[报告读取器](../scripts/capacity/main.go)要求从突发开始，窗口连续、审计增量相符、至少一个持续窗口、测试成功且有可测的存储增长。拒绝未完成、拼接、失败和时长不足的样本。窗口内累计的实际时间不含窗口间对账。请求、决策和分位数只汇总持续阶段。审计行总数包括预热、突发和发布探针，截止最后一次采样，不含后续深层角色验证。

| 预算 | 计算方式 | 三读节点样本示例 |
| --- | --- | ---: |
| 审计表及索引 | 审计关系增量 / 新增行数 × 平均行数/秒 × 保留秒数 × 1.3 | 225.26 B/行，7 天 164.942 GiB |
| WAL 日生成量 | 全库 LSN 增量 / 新增行数 × 平均行数/秒 × 86,400 × 1.3 | 349.83 B/行，36.595 GiB/天 |
| 进程 RSS 参考值 | 最大单进程 RSS 采样 × 1.3，向上取整 | 337 MiB |
| 滚动升级连接数 | (常驻实例 + 同时新增实例) × 每实例连接池上限 | (3 + 1) × 16 = 64 |

示例假定每秒平均 1,000 条决策审计，批量拆项。省略 `-dps` 使用实际持续阶段新增行速率。审计保留天数是规划输入，工具不会删除数据。预留容量需另计历史策略、管理审计、备份、索引膨胀和迁移。WAL 包含全库写入，实际盘占用取决于检查点、归档和复制延迟。复制中断预算可用日生成量乘以最长滞后天数做起始估算。每个副本单独计算。报告的 node_rss_delta_KiB 按节点列出末窗相对突发后的变化。可用 `-max-growth-mib` 限制单进程净增量，默认关闭。端点差值不能单独证明泄漏，需结合多窗趋势、GC 和实际负载判断。RSS 还需实测冷加载、最大快照和并发重建，不宜直接套作容器上限。

`-pg-budget` 输入扣除管理、迁移、其他应用和保留连接后的可用连接数，0 关闭检查。本机把预算设为 63 已验证命令返回非零。另以 `SCALE_MAX_P99=1ns` 验证超限会让测试失败。

## 双机切换与恢复冗余

沿用 [M10.3 的 SSH、工具和隔离私网要求](m10-reliability.md)。需要两台具备不同启动标识的 Linux 测试主机。原主机需能同时容纳旧数据和新副本。仅在获准演练的临时环境执行，远端应用监听回环，允许 SSH 本地转发。私有数据库链路未启用 TLS。

```sh
export DR_PRIMARY=drill@host-a DR_STANDBY=drill@host-b
export DR_PRIMARY_IP=10.99.18.1 DR_STANDBY_IP=10.99.18.2
make dr-test DR_ARCH=arm64 DR_MAX_RECOVERY_MS=15000
```

1. 启动同步复制与 Redis 主从。核实 remote_apply、强制确认审计、发布及回滚约束。断开主 Redis，等两实例订阅归零，提升副本并核对标记。漏通知后的第一次请求必须看到撤权。
2. 按确定顺序对比决策审计、操作审计、策略状态和历史版本。停止 PostgreSQL 主进程，确认两实例均返回服务器错误，提升备库后再次比对，检查允许与拒绝。恢复计时从停主前到两节点复查完成，包含故障探针和提升命令。可选的 DR_MAX_RECOVERY_MS 约束这段时间。
3. 新主继续授权和撤权。原主数据目录保持隔离，使用新主基础备份重建只读副本，恢复同步复制和反向 Redis 复制。重新打开首地址为只读端的双地址连接，核对旧权限没有复活。再发两版策略，验证 r7 撤权及两库内容。重建计时包含复核，单副本期间仍有丢失新写入的风险。
4. 检查两机临时目录和进程已经清理。真实故障中遇到旧主状态不明、复制落后或账目不符，应暂停切换并隔离写入。禁止同时启用两个写主或直接重启被隔离的数据目录。

[三轮原始记录](m10-endurance-data/dr.txt)来自本机 Virtualization.framework 上两套独立 ARM64 Linux 内核，各 2 vCPU、2 GiB 内存，点对点私网。PostgreSQL 18.7 与 Redis 8.12.2 来自 OrbStack 本地镜像。临时库在内存文件系统，使用 C locale，最小镜像缺少 locale 命令。

| 轮次 | 100 次远程确认 P95 | 停主到恢复 | 重新建立冗余并复核 | r5 / r7 撤权可见 |
| --- | ---: | ---: | ---: | ---: |
| 1 | 1.744 ms | 0.600 s | 2.408 s | 3 / 5 ms |
| 2 | 1.961 ms | 0.603 s | 2.430 s | 4 / 5 ms |
| 3 | 1.992 ms | 0.605 s | 2.536 s | 3 / 4 ms |

三轮停主前均确认 104 条决策、2 条成功和 2 条失败操作。重建后均核对 111 条决策、6 条成功和 2 条失败操作，逐行无差异。只覆盖本轮确认集。物理故障域、网络分区仲裁、自动选主、掉电持久性、异地恢复和生产 RTO/RPO 仍需单独验证。

## 基准与兼容

```sh
go test -run '^$' ./scripts/capacity ./internal/repo/cache -bench '^(BenchmarkReadReport|BenchmarkSnapshotCheck)$' -benchmem -benchtime=250ms -cpu=1 -count=10
```

[十轮原始数据](m10-endurance-data/bench.txt)中，读取合成的 2,880 个持续窗口和一个突发窗口，中位数 3.158 ms。内存仓储的热快照检查中位数为严格模式 1145.5 ns、事件模式 1105.0 ns。两项都不含真实网络。合成数据只测报告处理成本，不算长跑证据。

本轮未修改运行时请求、Schema、SDK、配置和授权语义。旧版日志缺少逐窗存储量，离线工具会明确拒绝。默认六项验收不依赖 SSH，也不自动触发全天负载。
