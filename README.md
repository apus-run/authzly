# authzly

Authorization, simplified.

Authzly 帮助多租户应用回答「谁能在什么条件下，对哪一个资源执行什么动作」。上游确认身份，Authzly 检查角色、策略和属性，默认拒绝。开启 Explain 可查看决策依据。

## v1.0.0 正式版

[下载 Linux amd64 和 arm64 发行包](https://github.com/apus-run/authzly/releases/tag/v1.0.0)或拉取 `ghcr.io/apus-run/authzly:v1.0.0`。Go 构建基线为 1.27.5，升级前请阅读[更新日志](CHANGELOG.md)和[发布、监控及回滚手册](docs/release.md)。生产环境从[生产配置模板](configs/production.example.yaml)开始，单独提供数据库连接、密钥与场景文件。模板默认采用严格一致性和强制审计。

```sh
make build && bin/authzly --version
make api-check
make monitoring-check
make docker-build
sh scripts/image.sh smoke
```

`make release` 生成两种 Linux 架构的压缩包和 SHA256SUMS。`make docker-build` 另外生成本地多架构 OCI 包，不推送镜像。[CI](.github/workflows/release.yml) 在标签与 VERSION 一致时生成相应的正式版或预发布草稿。[M11.1 镜像验收](docs/m11-validation.md)记录灰度、全天稳定性和容灾演练的范围、结果与正式版前待办。

## 快速开始

- **体验一次授权**。跟着[读者与文档示例](examples/policies/README.md)运行本机内存服务，验证放行、转让、撤权和审计。无需 PostgreSQL 或 Redis。
- **在 Go 进程内使用**。从[嵌入示例](examples/embedded/main.go)开始，由应用提供策略与属性。
- **部署独立服务**。按[本地部署](#本地部署)启动 PostgreSQL 和服务，通过 HTTP 或 gRPC 调用。生产部署请先读[鉴权与升级](#m90-部署与升级)。
- **评审架构**。阅读[产品设计与取舍](docs/product-architecture.md)和[授权决策规则](ARCHITECTURE.md#授权决策)。

两种接入方式共用 **RBAC (Casbin v3) + ABAC (CEL)** 内核。独立服务基于 [Gala](https://github.com/apus-run/gala)，用 GORM Gen 读写 PostgreSQL，按租户缓存授权快照，通过 Buf Protobuf 和 OpenAPI 3.0 维护契约。

## 目录结构

```text
authzly/
├── api/
│   ├── buf.yaml                # Buf v2 lint / breaking 配置
│   ├── buf.gen.yaml            # Protobuf + gRPC Go 代码生成配置
│   ├── proto/authz/v1/         # AuthzService Protobuf 契约
│   ├── openapi/openapi.yaml    # OpenAPI 3.0 契约（单一事实源）
│   └── gen/                    # 自动生成的 proto 与 openapi 代码（禁止手改）
├── cmd/
│   ├── server/                 # 服务入口（main.go + Wire 装配）
│   ├── migrate/                # PostgreSQL 迁移 CLI（golang-migrate）
│   ├── gen/dao/                # GORM Gen 查询生成入口
│   └── gen/oapi/               # oapi-codegen 生成入口
├── configs/
│   └── config.yaml             # 默认配置文件（支持 ENV_CONFIG 或 -c 覆盖）
├── core/                       # 公开的 Go 授权内核（Authorizer 接口、Engine、rbac/、abac/）
├── docs/                       # 架构设计文档与实施规格书
├── migrations/                 # SQL 迁移文件
├── internal/
│   ├── bootstrap/              # HTTP/gRPC/后台任务生命周期与协同优雅停机
│   │   └── ioc/                # 基础设施、HTTP/gRPC 装配与 OpenAPI 路由一致性测试
│   ├── domain/                 # 领域实体、值对象和共有错误
│   ├── repo/                   # 仓储接口与实现、GORM Gen DAO、租户快照缓存
│   ├── svc/                    # 授权用例编排与参数校验
│   ├── transport/
│   │   ├── rest/               # Gin HTTP 路由与请求、响应转换
│   │   └── grpc/               # AuthzService 实现与错误映射
│   └── infra/
│       ├── conf/               # 配置加载与 Fail-Closed 校验
│       ├── data/               # PostgreSQL (脱敏 SQL 日志) 和可选 Redis
│       ├── health/             # /healthz 存活性 + /readyz 就绪性探针
│       └── logger/             # 结构化日志 + 可选 lumberjack 轮转
├── pkg/                        # 跨包公共工具（errno, httpx, reqctx）
├── plugins/                    # 业务应用进程内中间件与身份桥接
├── sdk/                        # Go gRPC 客户端
├── web/                        # templ + HTMX + Basecoat 管理控制台
├── examples/                   # 嵌入、独立服务与身份桥接示例
└── scripts/
    ├── docker/                 # PostgreSQL 18 + Redis 8 本地依赖编排
    ├── lint/                   # golangci-lint 静态检查配置
    └── fmt.sh                  # goimports / gofumpt 格式化脚本
```

## 核心能力

- **混合授权引擎 (`core/`)**：
  - **RBAC (`rbac/`)**：基于 Casbin v3 的多租户域模型（`sub, dom, obj, act, eft`），支持角色继承与显式拒绝覆盖允许。
  - **ABAC (`abac/`)**：基于 `cel-go` 的类型化表达式求值器，强制编译期 `bool` 返回值校验、`CostLimit(10000)` 防 DoS 与程序缓存，采用 `deny-overrides` 决策语义。
  - **协同决策 (`Engine`)**：Fail-Closed，先执行 RBAC 再执行 ABAC；ABAC 显式 `deny` 覆盖 RBAC `allow`，支持单次 `Check`、批量 `BatchCheck` 与在线 `Simulate` 试算。
- **双协议 API**：
  - HTTP REST：`/api/v1/authz/check`、`/api/v1/authz/batch-check`、`/api/v1/authz/simulate`，以及 `/healthz`、`/readyz`。
  - gRPC：`authz.v1.AuthzService`（`Check`、`BatchCheck`、`Simulate`）及标准 `grpc.health.v1.Health`。
- **契约驱动开发**：
  - `make buf` / `make buf-lint` 校验并生成 Protobuf/gRPC 代码。
  - `make openapi` 从 `api/openapi/openapi.yaml` 生成 Go types、Gin 接口与客户端。
  - `make api-check` 自动校验 `buf format`/`buf lint` 以及 `TestOpenAPI_MatchesRegisteredRoutes`（确保 OpenAPI 与 Gin 路由 1:1 同步）。

## 类型化授权与升级

新接入建议使用类型化请求和统一策略集。[M10.0 接入与迁移](ARCHITECTURE.md#m100-统一授权输入与兼容边界)说明旧规则的优先级、迁移顺序与回退范围。可直接运行 `go test ./sdk/go -run '^TestReadOwnContract$' -count=1 -v`，对照同一条策略在嵌入式、Go SDK、HTTP 和原生 gRPC 下的结果。

现有 `subject` 和 `resource` 字符串继续有效。新增 `subject_kind` 和 `resource_kind` 后，两个字符串分别表示主体和资源的实例 ID。通过 `GET /api/v1/admin/policy-set` 读取租户策略集，再用 `PUT` 携带当前版本发布资源目录、属性约束和统一策略。嵌入式应用使用 `core.Engine.ReplacePolicySet`。

升级时先运行 `make migrate-up`，再升级服务端。类型化流量需要新版服务端。默认配置关闭 M2M 鉴权，仅用于可信开发环境。部署前请阅读[授权决策和租户边界](ARCHITECTURE.md#授权决策)及[策略示例与升级说明](docs/architecture-spec.md#m5-m6)。

## M8 策略治理

策略版本、发布审计和回滚使用 [000004 迁移](migrations/20261220000004_policy_versions.up.sql)。先执行 `make migrate-up`，再升级服务。每次统一策略集发布保留历史，回滚也生成新版本。Check 和 BatchCheck 返回实际使用的 `revision`，开启 `explain` 可查看命中的角色、条件和最终原因。

将 [示例策略](examples/policies/policy.json) 和 [测试场景](examples/policies/tests.json) 放在同一目录，按以下方式校验和比较。

```sh
go build -o bin/authzctl ./cmd/authzctl
bin/authzctl policy validate ./examples/policies
bin/authzctl policy test ./examples/policies
AUTHZLY_URL=http://127.0.0.1:8080 bin/authzctl policy diff ./examples/policies
```

`diff` 的 `changes` 是声明差异，`scenario_count` 是实际比较的本地场景数。数量为 0 时，空的 `scenario_changes` 表示没有场景可比较。即使行为未变，也可能与预期不符。此时 `scenario_failures` 列出未通过的场景名。

`apply` 会整体替换租户的统一策略集。请在审查过的目录中指定目标租户和当前版本，再执行 `bin/authzctl policy apply <目录>`。连接地址来自 `AUTHZLY_URL`，认证密钥来自 `AUTHZLY_API_KEY`。详见 [版本查询、回滚与兼容性说明](docs/architecture-spec.md#m8)。

## M9.0 部署与升级

示例配置使用开发模式，默认不开启应用鉴权。部署到生产时将 `server.environment` 设为 `production`，开启 `auth.enabled`，通过密钥管理系统提供 `AUTHZLY_HMAC_ACTIVE_KEY_ID` 和对应的 `AUTHZLY_HMAC_KEYS_<ID>`。新部署可使用 `auth.control_permissions: unified`。老系统请先按[权限对照表](docs/architecture-spec.md#m90)迁移，省略该项仍使用 legacy。

新建 PostgreSQL 实例按顺序执行以下命令。事先创建仅管理员可访问的 `$HOME/.authzly` 目录，用于保存首次管理员密钥。已有 system 应用时跳过第二步。

```sh
make migrate-up CONF=/etc/authzly/config.yaml
go run ./cmd/bootstrap-admin /etc/authzly/config.yaml "$HOME/.authzly/admin.key"
make run CONF=/etc/authzly/config.yaml
```

严格模式下可省略 Redis 配置。SDK 保留 `WithCacheTTL` 调用方式，升级后不再缓存决策。对要求立即撤权的服务，滚动升级前先将旧客户端的缓存 TTL 设为零。

<a id="m91-管理控制台"></a>

## M10.1 权限管理控制台

服务启动后打开 [本地控制台](http://127.0.0.1:8080/console/)，填写目标租户。启用 M2M 时使用获准访问该租户的应用密钥。生产环境通过同源 HTTPS 访问，限制管理入口，避免分发共享管理员密钥。页面仅在当前连接内保存凭证和草稿。

首次体验可以[从空租户完成读者示例](examples/policies/README.md#console)。日常管理从要修改的对象进入。

| 目标 | 入口与核验 |
| --- | --- |
| 授予或撤销某个人的访问 | **主体授权**按完整 ID 或类型与 ID 查找，管理角色绑定、期限与个人例外。用**带入调试**核验实际结果 |
| 修改共享权限 | **角色与继承**查看直接规则、继承关系和受影响的候选主体。**托管属性**按完整键维护主体或资源属性 |
| 发布策略 | **资源与动作**和**策略编辑**共用草稿，校验后核对差异再发布。整集 JSON 填写 `policy_set` 对象。版本冲突时复制草稿，刷新并手动合并 |
| 排查请求 | **权限矩阵**展示静态声明。**授权调试**调用实际检查，CEL 试算只计算表达式。**版本历史**可查发布后的决策审计，回滚只恢复策略集 |
| 管理接入 | **租户管理**创建、切换和调整租户。**应用凭证**签发或撤销密钥，明文仅显示一次。控制面权限由 system 租户授予 |

[设计与边界](docs/m10-console.md)和[复测方法](docs/architecture-spec.md#m101)说明权限提示、旧节点兼容与基准。控制台采用 [templ](https://templ.guide/)、[HTMX](https://htmx.org/) 和 [Basecoat UI](https://basecoatui.com/)，由 Go 服务渲染页面布局与导航片段，浏览器通过现有 REST API 加载授权数据。模板变更后执行 `make templ`。构建和运行服务无需 Node.js 或 CDN。

## M10.7 长尾延迟与生产 SLO

[验收记录与复测步骤](docs/m10-slo.md)列出 PostgreSQL 属性读取对照、每窗负载、磁盘和故障恢复证据。普通测试不依赖 Docker 或 SSH。

```sh
make slo-test                       # 两档各 2 分钟，每 30 秒独立判定
make docker-dr-test                 # 本地镜像 postgres:16 和 redis:7
```

`SLO_DURATION` 可调整每档时长，`SOAK_DIR` 可指定磁盘工作目录。验收要求 PostgreSQL 数据目录所在的块设备可见，保留同步提交和刷盘。Docker 演练使用同一宿主机的两个临时卷。跨主机切换另用 [make dr-test](docs/m10-endurance.md)，需要两台已获授权的隔离主机。

## M10.6 稳定性、容灾与容量规划

`make scale-test` 仍默认只测突发与容量边界。长跑另用 `make soak-test`，默认 24 小时。长跑默认在 `bin/.soak-data` 保留全程审计，可通过 `SOAK_DIR` 指定专用磁盘，先确认磁盘余量。双机故障注入仅由 `make dr-test` 对指定的两台隔离测试机执行。[验收与复测](docs/m10-endurance.md)包含预算参数、容量估算和双机切换记录。

```sh
make soak-test SOAK=2m > soak.log 2>&1 &&
  go run ./scripts/capacity -min-duration=2m -pg-budget=64 < soak.log
```

## M10.5 角色继承与容量治理

**升级前检查深层授权，尤其是 system 租户。** 默认遍历全部可达角色。原先超过十条边的允许和拒绝都可能生效。需要暂时保持旧结果时，先在全部实例设置 `consistency.legacy_role_depth: true`，再升级。嵌入调用可在加载策略前调用 `engine.RBAC().SetLegacyRoleDepth(true)`。

[迁移、容量配置和实测](docs/m10-capacity.md)说明缓存租户数、记录数和并发重建的作用范围。`make scale-test` 在原有压测后另外创建一个租户，验证 32 层继承、万条通配规则和超预算淘汰。

## M10.4 规模验证

`make scale-test` 启动独立的 PostgreSQL、Redis 和三个服务进程，发布 110,600 条策略，验证八个读取租户与另一个并发发布租户。依赖与 `make cluster-test` 相同，另需 `ps`。加上 `SOAK=30m` 可持续采样。测试保留全部审计直到退出，长跑前请核对可用磁盘。[测试配置、基准和横评边界](docs/m10-scale.md)包含复测命令。

## M10.3 可靠审计与强制回归

PostgreSQL 启用审计后，成功的管理写入和操作记录在同一事务提交。需要每次决策也取得数据库确认时设置 `audit.mode: required`。未确认时请求失败，批量不返回部分结果。省略模式时决策沿用异步队列。

发布前强制回归由服务端管理。设置 `publication.required: true`，在 `publication.suites` 为每个可发布租户列出 `tenant` 与受信任的 `file`。直接调用 REST、gRPC 或回滚旧版本都会重跑场景。升级时须保证所有写节点使用相同配置。[配置、双机演练与实测](docs/m10-reliability.md)说明故障边界。跨主机测试使用独立的 `make dr-test`，只对指定的两台隔离测试机执行。

## M10.2 权限来源与变更评审

**PostgreSQL 升级前先执行 `make migrate-up`**，确认已应用 [000005 迁移](migrations/20261220000005_audit_review.up.sql)，再滚动升级服务与控制台。内存模式可直接运行。

| 需要回答的问题 | 操作 |
| --- | --- |
| 为什么拒绝 | 在**授权调试**查看命中策略、角色继承路径、条件或时间窗。按权限跳到当前策略、角色绑定或托管属性 |
| 当时发生了什么 | 在**决策审计**按请求 ID 或请求模式查找，点**带入调试**核对当前结果。旧记录缺少模式时手动指定。切到**管理操作**查询变更，发布和回滚再核对版本历史 |
| 谁可能受影响 | 在**主体授权**按到期时间查询。在**角色与继承**反查直接和继承绑定。在草稿或回滚预览中分析启用策略影响的候选主体 |
| 草稿会扩大权限吗 | 在**场景回归**载入 [tests.json](examples/policies/tests.json)，按原用例核对基线和候选。修改输入后重新运行，已提供的场景全部通过才能在该页面提交 |

按[五次检查与一次回归](examples/policies/README.md#review)复现。评审只用显式样例。复查读取当前事实，异步审计存在丢失窗口。详见[设计与接口](docs/m10-review.md)和[测试与性能记录](docs/architecture-spec.md#m102)。

## M9.2 多实例验证

`make cluster-test` 在本机启动独立 PostgreSQL、Redis 和三个启用生产鉴权的服务进程，验证跨节点撤权、漏通知、断线重连、数据库重启、并发发布、批量版本一致性和审计入库。需以非 root 用户运行，并提供 `initdb`、`postgres` 和 `redis-server`。命令不复用现有数据库或生产配置。

生产部署默认使用 `strict`。事件模式允许业务租户在通知丢失时短暂读取旧策略，`system` 管理权限固定严格校验。连接池默认每实例 16 个连接。共用 Redis 的不同部署要配置独立的 `redis.channel`。详见[升级约束、故障处理与压力测试报告](docs/architecture-spec.md#m92)。

## 本地部署

```bash
# 1. 启动本地 PostgreSQL (25432) 与 Redis (26379)
make docker-up

# 2. 应用 PostgreSQL 迁移
make migrate-up

# 3. 启动服务（HTTP :8080, gRPC 127.0.0.1:9090）
make run

# 4. 契约与测试验证
make buf
make openapi
make api-check
make test
```

## 常用命令

```bash
make dao             # 根据 Go 模型离线生成 PostgreSQL 查询代码
make wire            # 重新生成 cmd/server/wire_gen.go
make buf             # 生成 Protobuf / gRPC 代码
make openapi         # 生成 OpenAPI Go types / server / client
make templ           # 根据 web/*.templ 生成 Go 页面组件
make api-check       # 校验 Proto 规范与 OpenAPI/Gin 路由一致性
make test            # 运行带 -race 与乱序检测的单元测试
make scale-test      # 十万级策略、多租户、批量读取和并发发布
make cluster-test    # 真实 PostgreSQL、Redis 与三个服务进程的独立验收
make console-test    # 可选，使用本机 Chrome 和 playwright-core 做控制台端到端验收
make lint            # 首次下载固定版本的 golangci-lint，运行静态扫描
make build           # 编译生产二进制到 bin/authzly
```

`make lint` 使用项目固定的 golangci-lint v2.16.0，首次执行将官方二进制安装到 `bin/tools/`。该版本支持 Go 1.27，配置位于 `scripts/lint/.golangci.yaml`。
