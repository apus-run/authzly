# Authzly 发布、升级与回滚

## 版本与冻结范围

`VERSION` 是发行版本的唯一来源。RC 阶段只接受兼容修复、测试与运维变更。OpenAPI 的 `info.version` 继续为 0.3.0，RPC 继续使用 v1。协议字段、状态码、授权语义、SDK 和现有迁移保持兼容。当前数据库目标为 `20261220000005`。不要把产品版本号填入数据库迁移命令。

`make api-check` 先比对 `api/contract.sha256`，再检查 Buf 格式、Lint 和路由。清单包含协议源与生成的 Go 代码，新增、删除、内容变化均报错。它不能检测服务端行为变化，SDK 契约与拒绝优先等语义由 `make test` 回归。冻结期禁止通过刷新基线消除失败。未来解冻时先评审兼容性、执行生成命令，再单独审查 `sh scripts/contract.sh` 输出与旧清单的差异。

## 构建和交付

仓库根目录使用 go.mod 指定的 Go 版本、Git、Make、tar、shasum、Buf、Node、Chrome、PostgreSQL、Redis 和 Docker Buildx。使用普通用户运行集群测试，把 `initdb`、`postgres` 和 `redis-server` 放入 PATH。发布前在干净检出上运行以下命令。

```sh
go mod tidy -diff
go mod verify
make lint test api-check cluster-test console-test scale-test
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
make monitoring-check
make docker-build
sh scripts/image.sh smoke
(cd bin/release && shasum -a 256 -c SHA256SUMS)
```

- `make build` 只编译本机服务。`make release` 在 `bin/release` 生成 Linux amd64 和 arm64 压缩包及校验和。解压到空目录，在目录根执行命令。用 `bin/authzly --version` 核对版本和提交，再用 `shasum -a 256 -c api/contract.sha256` 复核协议。直接运行 `go run` 默认报告 dev。带 dirty 或 unknown 的包只用于本地验证。
- `make docker-build` 用这两个包生成 `bin/authzly.oci.tar`。Dockerfile 的上下文是 `bin/release`，最终镜像只含四个静态程序和 SQL。支持非 root、只读根文件系统。没有 shell 或内置 CA，按需挂载企业 CA 或系统证书包。构建不推送镜像。
- PR、main 和手动验证均无发布权限。向 apus-run/authzly 推送与 VERSION 相同的正式版或 RC 标签，验证通过后才使用同一批压缩包推送 `ghcr.io/apus-run/authzly:<标签>` 并创建 GitHub 发布草稿。只有 RC 会标为预发布。只给发布任务写权限。不更新 Docker 的 latest，不自动部署。仓库管理员应保护发行标签，禁止重用版本号。若镜像已推送而草稿创建失败，先核对现有摘要和制品，再补建草稿。
- 发布人复核校验和、镜像索引中的两个平台、变更记录和灰度结论，记录提交与镜像 digest。生产节点按 digest 部署。校验和只用于核对内容，发布来源还需通过受信任的仓库和流水线核实。

## 部署前

1. 记录上一版可启动的镜像摘要、配置、密钥 ID、场景文件和数据库版本。暂停管理写入，备份 PostgreSQL，在隔离库演练恢复并核对策略版本、角色、应用及审计行数。新库没有旧版本可回切，必须准备上游拒绝保护。
2. 从 `configs/production.example.yaml` 复制到受控目录。在部署系统中填入实际 DSN，保留 TLS 校验和 CA 路径。服务使用最小权限账号，迁移单独使用有 DDL 权限的配置，指向当前可写主库单地址。配置文件不展开 shell 变量，避免在命令行、镜像或日志中传递 DSN。
3. 管理密钥由密钥系统提供。默认活动 ID 是 k1，`AUTHZLY_HMAC_KEYS_K1` 的值为至少 32 个随机字节的 Base64。轮换时先在所有实例增加新密钥，再切换 `AUTHZLY_HMAC_ACTIVE_KEY_ID`，保留旧密钥直至旧应用凭据和回滚窗口均已处理。不要在重启时重新生成。
4. 在所有写节点挂载可信的租户回归用例。模板要求 `/etc/authzly/default/tests.json`，按实际租户补全 `publication.suites`。缺文件会阻断启动，未配置租户不得发布或回滚。运行 `bin/authzctl policy test <策略目录>` 预查。场景文件在启动时读取。
5. 模板使用 strict、强制决策审计、统一控制权限，关闭 gRPC。旧集群先保留原权限模式，迁移 system 策略并复核管理员权限后统一切换。排查超过十层的继承，必要时全节点暂用 `legacy_role_depth: true`。启用 gRPC 对外监听需指定 TLS 证书和密钥。HTTP 只接入受控内网或同源 HTTPS 代理，隔离控制台、管理接口和指标。按滚动期间峰值进程数乘每实例 16 个连接，并为迁移和管理保留余量。

## 迁移、灰度与放量

从发行包根目录执行。先检查已有 schema 是否 dirty，遇到 dirty 停止升级，检查失败迁移和真实表结构。禁止直接 force 跳过。只有一名迁移执行者。

```sh
bin/migrate -c /etc/authzly/migrate.yaml version
bin/migrate -c /etc/authzly/migrate.yaml up
bin/migrate -c /etc/authzly/migrate.yaml version
# 新库首次初始化，目标目录 0700，文件必须不存在。已有 system 应用跳过。
bin/bootstrap-admin /etc/authzly/config.yaml /secure/admin.key
bin/authzly -c /etc/authzly/config.yaml
```

复核结果应为 `20261220000005 (dirty=false)`。容器中迁移和初始化使用 `--entrypoint /bin/migrate` 或 `--entrypoint /bin/bootstrap-admin`。初始化需要临时挂载可写密钥目录。日常服务只需只读配置，确保 UID 65532 可读。容器默认从 `/etc/authzly/config.yaml` 读取，已设置 ENV_CONFIG 时服务优先使用该路径。

```sh
# IMAGE 由部署系统提供，包含已核对的索引 digest
docker run --read-only --cap-drop ALL --security-opt no-new-privileges \
  --stop-timeout 30 -p 127.0.0.1:8080:8080 \
  -v /etc/authzly:/etc/authzly:ro -e AUTHZLY_HMAC_KEYS_K1 "$IMAGE"
```

- 新节点先不接业务流量。探测 `/healthz` 与 `/readyz`，在隔离租户验证无凭据被拒、合法允许、显式拒绝、跨租户拒绝、批量结果、撤权可见、策略版本及审计。未通过不放量。
- 先只引入一个节点，再按实际流量逐步放量。升级过程中保留可回切节点。强制审计的吞吐和故障特性须用目标库复测。测试集群的异步审计吞吐不能直接用于容量承诺。
- 两档测试负载按完整 30 秒窗口判定，常规档至少 48 请求/秒且 P99 ≤ 500 ms，高负载档至少 650 请求/秒且 P99 ≤ 250 ms。低业务流量不能判为吞吐不足。用客户端或网关测端到端耗时。`make slo-test` 在新建的本机临时集群验证，默认每档 2 分钟。候选镜像使用 [M11.1 灰度、长测和容灾流程](https://github.com/apus-run/authzly/blob/v1.0.0/docs/m11-validation.md)，逐项记录镜像摘要、存储和实际故障域。

## 监控与处置

合并 `scripts/monitoring/prometheus.example.yml` 中的抓取配置与规则文件到现有 Prometheus。让 job 为 authzly，逐实例抓取受控内网的 `/metrics`。用实际服务发现替换示例地址，并通过现有 Alertmanager 将 critical 路由到值班人员。用 blackbox 或平台探针独立访问 `/readyz`，指标可抓取不能说明数据库可用。可用 `make monitoring-check PROMTOOL=promtool` 使用本机工具。

| 告警 | 第一项操作 |
| --- | --- |
| AuthzlyScrapeFailed | 检查服务发现、实例存活与就绪，摘除不就绪节点 |
| AuthzlyAuditFailure | 暂停放量，核查审计表、锁与磁盘，核对失败窗口内已确认记录，保留拒绝保护 |
| AuthzlyReloadFailed | 对照策略 revision、数据库错误及快照加载，停止有问题的策略发布 |
| AuthzlyPublishFailed | 检查 Redis 频道与订阅，核对写入是否已提交，禁止盲目重发。必要时切回 strict |
| AuthzlySlowStage | 按阶段区分凭据、属性、求值和审计。检查冷启动与数据库慢查询 |
| AuthzlyPoolWaiting | 结合连接上限、活跃连接、锁等待和慢 SQL 排查，先减少并发压力 |

慢阶段阈值为 200 ms。告警规则中的频次和连接池等待阈值为起始值，按基线调整。`authz_check_duration_seconds` 只计求值。发生越权、撤权失效、审计缺口或异常跨租户结果时立即停止引流，先隔离，再复核。

## 回滚

1. 暂停放量及管理写入，保存版本、失败样本、审计游标和当前数据库备份。摘除候选节点，再发 SIGTERM，预留排空时间，检查审计写入结果。上游收到错误时维持默认拒绝。
2. **程序回退**。在已验证兼容当前 schema 的前提下，切回记录的旧摘要和配套配置，保留仍在使用的密钥。先做单节点允许、拒绝、撤权和审计复查，确认后恢复流量。出现跨租户问题时不得自动恢复。
3. **策略回退**。仅在问题来自策略时，按租户确认当前 revision 和目标版本，通过控制台重新发布历史版本。回滚仍需通过回归校验。角色、个人覆盖、属性与应用密钥需分别复核。
4. **数据库恢复**。程序回退通常无需降库。旧程序不兼容时隔离写入，从已验证备份或时间点恢复到新库，核对备份后的授权变更、被撤销凭据和审计增量，确认只有一个写主后换库。最后一条 down 会删除操作审计表和决策来源列，禁止作为常规回退命令。保留原库供对账。
