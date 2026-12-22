# Authzly 架构

Authzly 是一个单一职责的 Go 授权服务。[服务入口](cmd/server/main.go) 在同一进程内提供 HTTP 和可选的 gRPC 接口，两者共用授权服务和按租户隔离的策略快照。上游负责身份认证，并向 Authzly 提供主体、租户和请求属性。Authzly 不签发令牌，也不管理登录会话。

**策略由 PostgreSQL 持久化。** 初始迁移会创建 `default` 租户及其版本记录。服务按需加载策略，没有命中允许规则时默认拒绝。管理接口通过 [ControlService](internal/svc/control.go) 写入策略。

嵌库模式、插件、Go SDK 和示例见[接入方式](#接入方式)。

## 架构取舍与参考实现

[三项目对比与 M10 改造清单](docs/comparison-and-roadmap.md)记录 Authzly 相对两个参考项目的优势、短板、待验证项和分阶段验收条件。

[产品设计与取舍](docs/product-architecture.md)从接入、变更和排障三个任务梳理两个参考项目的源码与适用边界。[可运行示例](examples/policies/README.md)展示同一版本下的两种拒绝原因。快照固定了策略和角色关系，托管属性由服务在检查时另行读取。回滚只能恢复统一策略集。

Authzly 保持模块化单体。服务部署时，控制面和决策面共享租户边界、策略模型和编译逻辑。写入需要事务和版本校验，检查只读已发布的快照。嵌入应用自行加载策略，直接使用同一个 Go 内核。两种部署都不需要管理控制台参与授权。

| 参考实现 | 采用的设计 | 在 Authzly 中的边界 |
| --- | --- | --- |
| authz-master 的资源目录、策略表单和检查页 | 用资源类型约束可选动作，从声明定位到一次具体检查 | 上游持有用户和业务实例。只存选择器、授权关系和必要的托管属性，不同步完整业务目录 |
| authz-master 的策略编译与查找 | 将选择器索引与 CEL 编译放在快照构建阶段 | 以租户为单位按需重建，不展开所有主体与实例组合，不缓存最终决策 |
| permission-platform-master 的业务隔离与批量检查 | 从可信上下文约束操作范围，按输入顺序返回结果 | 复用租户作为隔离单位。每批每租户固定一份快照，不再叠加一套业务 ID 或独立的并发检查流程 |
| permission-platform-master 的混合授权与属性来源 | 角色参与条件匹配，属性区分请求值和托管值 | 按字段声明来源。类型化请求必须命中明确允许，缺失策略不能放行。已有拒绝和求值错误继续阻止访问 |

扩展前先检查能否由现有模型表达。增加一种资源或动作优先修改策略目录。涉及授权语义的变更集中在内核。页面展示、筛选和差异比较留在客户端，不能引入另一套决策逻辑。具体代码依据见[参考实现与取舍](docs/m9-console.html#basis)和[源码索引](docs/m9-console.html#codeindex)。

## M10.0 统一授权输入与兼容边界

业务接入按租户、主体、角色、资源、动作、策略六个概念组织。角色是通过绑定和继承得到的可信关系，调用方只需提交主体和资源的类型、实例 ID、动作及可提交的属性。新接入优先使用 `core.NewRequest` 和 `Authorizer.Check`。SDK 与嵌入式共用接口，避免再增加一个解析冒号字符串或丢弃错误的便捷方法。

| 入口 | 约定 | 兼容行为 |
| --- | --- | --- |
| [请求模型](core/request.go) | 任一类型有值即要求类型化校验，两种类型必须成对。检查要求具体主体、资源和动作 | 两种类型均空时保留不透明 ID。原始 ID 中允许冒号，永不拆分 |
| HTTP、gRPC、Go SDK | 传输层只转换字段，成功响应的 typed 标记取自同一个请求模型 | SDK 拒绝未确认类型化请求的旧节点。接口、字段号和现有请求结构不变 |
| 服务与内核 | 服务先约束调用方租户、检查输入，再读属性。内核独立校验以支持直接嵌入 | 传统试算允许稀疏输入。类型化试算遵守检查的输入约束，只返回 CEL 结果 |
| 角色与属性 | 组合键用于关系和属性查询，CEL 使用原始实例 ID。租户默认值只在确认调用范围后应用 | 不把请求属性升级成托管属性。SDK 不传输嵌入式的可信属性 |

### 旧模型迁移顺序

1. 保留原路由语义。例如传统的 `user:alice` 读取 `doc:42` 仍按已有 RBAC、主体覆盖及旧 ABAC 判定。盘点主体和角色的直接授权、通配规则与显式拒绝。
2. 在同一租户注册 `doc.read`，声明托管字段 `owner`，发布[统一策略](examples/policies/policy.json)。复用已核实的组合键绑定。对允许和拒绝分别跑场景测试，检查旧显式拒绝与严格模式的影响。
3. 由业务路由固定切换到 `user` / `alice` 与 `doc` / `42`。类型化请求必须有统一策略允许。原有 RBAC 主体覆盖先于角色规则，RBAC 判为拒绝或旧 ABAC 显式拒绝时仍拒绝。旧允许单独不能放行。遇错禁止回退重试传统模式。
4. 核对真实请求后再决定是否清理旧配置。回退接入版本与回滚统一策略集是两项独立操作。详细优先级见[授权决策](#授权决策)。

**消融方法**　在同一份继承与通配规则上比较完整路径、移除候选索引后的 Casbin 模型求值，以及仅按主体直接匹配的结果。比较前先确认语义等价。缺少继承或拒绝语义的路径不能替代线上实现。基准只衡量局部成本。

## 请求路径

```mermaid
flowchart TD
    HTTP["HTTP / Gin"] --> REST["internal/transport/rest"]
    GRPC["gRPC / AuthzService"] --> RPC["internal/transport/grpc"]
    REST --> SVC["internal/svc · Service"]
    RPC --> SVC
    SVC --> M["租户快照管理器"]
    M --> E["core · Engine"]
    M --> SNAP["TenantPolicyReader"]
    REST --> CTRL["ControlService"]
    RPC --> CTRL
    CTRL --> WRITE["PolicyAdminStore"]
    WRITE --> TABLES["按表独立的 DAO"]
    TABLES --> PG["PostgreSQL"]
    SNAP --> PG
    CTRL -.->|提交后失效| M
    E -->|Check / BatchCheck| RBAC["RBAC · Casbin v3"]
    E -->|Check / BatchCheck| ABAC["ABAC · 策略匹配"]
    E -->|类型化检查| POL["core/policy · 资源目录与统一策略"]
    POL --> CEL
    ABAC --> CEL["CEL 表达式求值"]
    E -->|Simulate| CEL
    HTTP --> HEALTH["健康探针"]
    HEALTH -->|/readyz| DEPS["PostgreSQL"]
```

[REST](internal/transport/rest/handler.go) 和 [gRPC](internal/transport/grpc/handler.go) 处理请求解码、字段转换和响应映射。[服务层](internal/svc/service.go) 校验参数并将请求上下文传给[授权引擎](core/engine.go)。新增授权操作时，在服务层实现一次，再接入两个协议入口。

| HTTP 路由 | `authz.v1.AuthzService` 方法 | 行为 |
| --- | --- | --- |
| `POST /api/v1/authz/check` | `Check` | 返回一次授权决策。拒绝也是正常的决策结果。 |
| `POST /api/v1/authz/batch-check` | `BatchCheck` | 每批 1–100 项。先校验整批，再按租户批量读取属性。同一租户固定一份快照，按输入顺序求值。单项拒绝不影响后续项，遇错则整批失败。 |
| `POST /api/v1/authz/simulate` | `Simulate` | 只对给定输入试算一条 CEL 表达式，返回 `matched`。跳过已有策略，也不写入策略。 |
| `GET /api/v1/authz/subjects/{id}/permissions` | `ListSubjectPermissions` | 展开角色和静态 RBAC 权限。类型化主体使用完整的 `kind:id`。 |

HTTP 契约见 [OpenAPI](api/openapi/openapi.yaml)，gRPC 契约见 [Protobuf](api/proto/authz/v1/authz.proto)。试算表达式出错时，HTTP 返回 400，gRPC 将错误写入 `SimulateResponse.error`，调用方需检查该字段。

## 授权决策

普通应用的有效租户由认证上下文确定。服务层在读取属性、策略和审计日志前核对租户，包括每个批量项、试算、权限查询和管理写入。省略租户时继承调用方租户。系统应用可以指定目标租户，租户目录只开放给系统应用。未启用 M2M 时保留显式租户或 `default`，仅适合可信环境。

RBAC 按主体拒绝、主体允许、角色拒绝、角色允许的顺序返回三态结果。主体覆盖仍优先于角色。下表适用于默认混合模式的传统请求。

| RBAC | ABAC | 决策 |
| --- | --- | --- |
| 显式拒绝 | 跳过 | 拒绝 |
| 允许或未命中 | 显式拒绝 | 拒绝 |
| 允许或未命中 | 允许 | 允许 |
| 允许 | 未命中 | 允许 |
| 未命中 | 未命中 | 拒绝 |

`rbac_then_abac` 要求 RBAC 先允许，匹配范围内有 ABAC 策略时还须通过 ABAC。求值错误始终拒绝。Check 和 Simulate 共用可信 ID、角色、时间和属性处理。试算只返回候选表达式的布尔结果。CEL 成本上限为 10,000。

### 类型化请求和统一策略

`subject_kind` 与 `resource_kind` 同时提供时，原有 `subject` 和 `resource` 表示实例 ID。使用 `kind:id` 查询角色关系、直接覆盖、旧策略和托管属性。CEL 的 `id` 是实例 ID，`kind` 是类型。未提供类型的请求保留原有不透明字符串语义。调用方必须在业务路由固定两种请求的使用方式，禁止让终端自行选择授权模型。

类型化检查要求注册资源和动作、满足 Schema 并命中统一策略的允许规则。沿用 RBAC 显式拒绝、已有 ABAC 拒绝和严格模式的额外限制。旧的通配允许不会自动授予新类型的权限。策略内主体、资源、动作、有效期、条件取交集，各选择器列表内部取并集。任何命中拒绝优先。详见 [M5/M6 规格和升级步骤](docs/architecture-spec.md#m5-m6)。

## 授权领域

[`internal/domain`](internal/domain/) 定义租户内的业务对象与跨存储实现共用的规则。服务层校验调用方和操作目标，仓储负责读写与事务，授权决策由 [core](core/) 执行。

| 业务场景 | 领域对象与约束 |
| --- | --- |
| 租户与应用接入 | [Tenant](internal/domain/tenant.go) 决定隔离范围、启停状态与决策模式。创建时补齐默认值，局部更新保留未指定的设置。[App](internal/domain/app.go) 表示租户下的调用应用，密钥摘要不参与 JSON 序列化。 |
| 角色与权限继承 | [Role](internal/domain/role.go) 通过 [RolePolicyRule](internal/domain/role_policy.go) 关联资源和动作。[RoleInclusionLink](internal/domain/role_inclusion.go) 中父角色继承子角色权限，新增关系不能成环。 |
| 临时授权与直接覆盖 | [SubjectRoleBinding](internal/domain/subject_role.go) 和 [SubjectOverrideRule](internal/domain/subject_override.go) 共用 [ValidityWindow](internal/domain/validity.go)。生效时刻包含在内，到期时刻立即失效。即使租户版本不变，跨过时间边界也要刷新快照。 |
| 属性与条件 | [AttributeSet](internal/domain/attribute.go) 保存主体或资源的托管属性。[ABACSchema](internal/domain/abac_schema.go) 描述属性结构，[ABACPolicy](internal/domain/abac_policy.go) 保存条件规则。类型化策略使用随 [policy.Set](core/policy/set.go) 发布的资源定义。 |
| 发布、回滚与审计 | [PolicyRelease](internal/domain/policy_version.go) 保存一次发布的策略文档和版本信息。[TenantSnapshot](internal/domain/tenant_snapshot.go) 汇集某一时刻的有效授权，加载前核对租户和规则效果。[AuditLog 与 OperationLog](internal/domain/audit_log.go) 分别记录实际检查和控制面写入。角色变更也会推进租户版本，因此每个租户版本未必都有对应的策略发布记录。 |

## 启动、依赖与停机

- **装配**　[Wire](cmd/server/wire.go) 创建共享的引擎和服务。[InitHTTP](internal/bootstrap/ioc/http.go) 直接注册健康探针和授权路由，[InitGRPC](internal/bootstrap/ioc/grpc.go) 注册授权服务。启用审计时，后台任务负责批量写入和停机排空。
- **监听**　[配置加载器](internal/infra/conf/config.go) 优先读取 `ENV_CONFIG`，其次使用 `-c` 或 `--conf`，默认读取 [configs/config.yaml](configs/config.yaml)。随仓配置监听 HTTP `:8080` 和 gRPC `127.0.0.1:9090`。将 `server.grpc.addr` 留空可关闭 gRPC。非回环地址必须配置 TLS 证书和私钥。
- **数据依赖**　PostgreSQL 模式初始化数据库，按需启用 Redis 通知。内存模式不依赖外部存储。默认严格模式在权限检查时向 PostgreSQL 校验租户策略版本和时间边界。控制面提交变更后使本地缓存失效，并在已配置 Redis 通知器时发布变更事件。[迁移命令](cmd/migrate/main.go) 单独运行。
- **健康检查**　`GET /healthz` 检查 HTTP 存活状态。`GET /readyz` 在 PostgreSQL 模式执行 `SELECT 1`，失败返回 503。Redis 只加速失效通知，不影响就绪状态。[gRPC 健康服务](internal/bootstrap/grpc.go) 反映监听和停机状态，不执行上述依赖检查。
- **停机**　[bootstrap.App](internal/bootstrap/app.go) 在收到 SIGINT、SIGTERM 或任一监听服务退出时协调停机。HTTP 停止接收新请求，两个服务共用 10 秒的优雅关闭期限。退出时 Wire 清理函数依次释放 Redis 和 PostgreSQL 资源。

## PostgreSQL 策略读写

[DAO](internal/repo/dao/) 按表组织读写方法，文件名与 [Go 模型](internal/repo/dao/model/) 一一对应。例如，[AttributeDAO](internal/repo/dao/attribute.go) 将同一租户的主体和资源分组读取，[SchemaDAO](internal/repo/dao/abac_schema.go) 管理 ABAC 属性模式。

[TenantPolicyReader](internal/repo/dao/tenant_policy_reader.go) 实现 [repo.TenantPolicyReader](internal/repo/tenant_policy_reader.go)，为[租户快照缓存](internal/repo/cache/manager.go)加载有效策略并校验版本和时间边界。缓存只依赖这两个读取方法。管理端与快照读取复用各表的查询方法。例如，读取[主体角色绑定](internal/repo/dao/subject_role.go)时，快照按事务时间筛选有效绑定，管理端可以查看全部绑定。

每张表都有独立的 DAO 和构造函数。仓储接口与内存实现放在 [repo](internal/repo/) 下与 DAO 同名的文件中，例如 [RoleStore](internal/repo/role.go) 和 [RoleDAO](internal/repo/dao/role.go)。单表操作可直接依赖相应接口。

[PolicyAdminStore](internal/repo/policy_admin.go) 为管理服务组合各表的接口。[PostgreSQL 装配](internal/repo/dao/policy_admin.go) 只负责组合，具体查询和写入由各 DAO 实现。内存实现共用 [MemoryStore](internal/repo/repository.go) 中的租户数据和锁。[策略版本](internal/repo/policy_version.go)和[批量属性查询](internal/repo/attribute.go)保留独立的可选接口。[cache.ChangeNotifier](internal/repo/cache/pubsub.go) 与 Redis、Noop 通知器集中在同一文件。领域实体和值对象由 `internal/domain/` 提供。

- **生成**　[SQL 迁移](migrations/) 管理表结构。[Go 模型](internal/repo/dao/model/) 按表拆分，每张表对应一个独立文件，文件名使用模型名的蛇形写法，如 `RolePolicy` 对应 `role_policy.go`。修改模型或[生成器](cmd/gen/dao/main.go)后，运行 `make dao` 离线生成 [query 包](internal/repo/dao/query/)，无需连接 PostgreSQL。
- **读取**　DAO 使用 Gala 提供的当前连接，在同一个只读 `REPEATABLE READ` 事务中读取租户版本、角色关系、有效授权、ABAC 策略和下一个时间边界。角色绑定和主体覆盖使用数据库时间。统一策略的有效期按每次求值的服务端 UTC 时间判断。两者均包含起点，排除终点。
- **更新**　跨表时间边界查询和原子递增版本的 `UPDATE ... RETURNING` 由生成器中的 SQL 接口定义。[TenantDAO](internal/repo/dao/tenant.go) 创建租户时初始化版本为 1。角色、授权关系等变更通过 [mutatePolicy](internal/repo/dao/policy_transaction.go) 在同一事务中写入数据并递增版本。[PolicyStateDAO](internal/repo/dao/policy_state.go) 发布策略时按期望版本更新文档，并在同一事务内写入版本元数据。任一步失败都会回滚。单独递增版本由 [PolicyRevisionWriter](internal/repo/policy_state.go) 提供，内存模式由 `MemoryPolicyAdminStore` 实现，PostgreSQL 模式由 `PolicyStateDAO` 实现。

## 当前服务的变更与验证

修改装配后运行 `make wire`。修改契约后，分别用 `make openapi` 或 `make buf` 重新生成代码。`make api-check` 检查 Proto 格式和规范，并通过[路由测试](internal/bootstrap/ioc/openapi_test.go) 对比 OpenAPI 与实际注册的 HTTP 方法和路径。授权语义和协议行为由 `make test` 覆盖。

## 接入方式

Go 应用可在进程内执行授权，也可通过 SDK 调用独立服务。业务代码和中间件依赖同一个 `core.Authorizer`，在应用启动时选择实现。其他语言通过 gRPC 复用服务端的决策逻辑。

```text
authzly/
├── core/                   # 公开的 Go 授权接口、请求与决策类型、本地 Engine
├── plugins/                # 接入业务应用的进程内中间件与身份桥接
│   ├── http/               # net/http 中间件
│   ├── gin/                # Gin 中间件
│   ├── grpc/               # 业务服务的 gRPC 拦截器
│   └── authnly/            # 从 Authnly 认证上下文提取主体
├── sdk/                    # 基于 authz.v1.AuthzService 的远程客户端
│   ├── go/                 # 与 core.Engine 实现同一个 core.Authorizer
│   ├── typescript/         # Node.js 与 Edge 客户端（规划）
│   └── python/             # Python 客户端（规划）
└── examples/
    ├── embedded/           # 在应用内配置策略并调用本地引擎
    ├── standalone/         # 通过 SDK 调用独立部署的 cmd/server
    └── with-authnly/       # 先由 Authnly 认证，再由 Authzly 检查权限
```

### 本地引擎与 Go SDK 的共同接口

本地引擎实现了 [core.Authorizer](core/authorizer.go)。[远程 Go SDK](sdk/go/client.go) 通过 [gRPC 契约](api/proto/authz/v1/authz.proto) 实现以下三个方法。

```go
// Authorizer 由本地 *core.Engine 和远程 Go 客户端共同实现。
type Authorizer interface {
    Check(ctx context.Context, req Request) (Decision, error)
    BatchCheck(ctx context.Context, items []Request) ([]Decision, error)
    Simulate(ctx context.Context, expression string, input Request) (bool, error)
}
```

[契约测试](sdk/go/contract_test.go) 同时运行嵌入式引擎和通过进程内 gRPC 连接的 Go SDK。独立服务每批接收 1–100 项。嵌入式应用自行限制批量大小。所有请求通过 Go SDK 实时访问服务端，避免缓存越过规则有效期或托管属性的变更时间。SDK 会检查服务端的 `typed` 标记，遇到旧服务端时返回 `ErrTypedUnsupported`。

### 插件与远程调用的边界

- **业务应用**　`plugins/http`、`plugins/gin` 和 `plugins/grpc` 从业务请求构造授权输入，调用 `Authorizer.Check`，仅在明确允许且无错误时继续执行。现有 `internal/transport/` 继续负责对外提供 Authzly 服务。
- **身份桥接**　仅 `plugins/authnly` 依赖 Authnly。桥接层读取已认证的 `LoginType` 和 `LoginID`，按业务约定映射主体，并从可信业务上下文获取租户。两个项目的核心包保持独立。Authnly 的 `HasAuthority`、`GetAuthorities` 与这里的决策接口职责不同。
- **多语言 SDK**　各语言以同一份 Protobuf 契约为准，统一字段映射、决策结果和错误处理。TypeScript 面向 Node.js 和 Edge，Edge 的传输适配方式需按目标运行环境验证。

## M7 决策执行路径

```mermaid
flowchart LR
    DB[租户策略投影] --> BUILD[构建角色及策略索引和 CEL 程序]
    BUILD --> VERIFY{版本及时间边界有效}
    VERIFY -->|是| SNAP[原子发布租户快照]
    VERIFY -->|否| RETRY[有限重试或拒绝]
    BATCH[批量输入] --> ATTR[校验租户并批量读取属性]
    ATTR --> PIN[每租户选取一次快照]
    SNAP --> PIN
    PIN --> MATCH[按输入顺序匹配和求值]
    MATCH --> OUT[逐项决策与审计]
```

[执行规格与兼容性](docs/architecture-spec.md#m7)说明索引匹配、版本边界、撤权和批内一致性。发布时生成的索引和 CEL 程序不写入数据库。嵌入式调用与独立服务共用决策实现。

## M8 策略治理

统一策略集的发布和回滚共用租户版本检查。每次成功写入都保存不可变的策略副本和变更记录。回滚把旧内容作为新版本发布，保留中间版本和并发更新保护。历史仅包含资源目录、Schema 和统一策略，独立的角色、覆盖、旧 ABAC 和托管属性保持现状。

```mermaid
flowchart LR
    G[Git 中的策略和测试] --> C[authzctl 校验、测试和比较]
    C --> P[携带期望版本发布]
    H[租户历史] --> R[选定回滚版本]
    R --> V[重新验证 CEL 和 Schema]
    P --> V
    V --> T[同一事务更新当前版本和历史]
    T --> H
    T --> N[提交后通知快照失效]
    N --> D[Check 和 BatchCheck]
    D --> A[版本、解释及决策审计]
```

[治理契约和运维说明](docs/architecture-spec.md#m8)列出接口、权限、兼容边界和验证方法。

## M9.0 授权一致性与控制面

- **只缓存编译好的策略**。SDK 每次检查都调用服务端。旧调用方可以保留 `WithCacheTTL`，升级后参数不再启用最终决策缓存。严格模式在每个独立请求或批次首次访问租户时检查数据库版本和有效期。批内已取得的快照保持不变。
- **只维护一条失效链路**。写事务提交后先在本机失效，再按需发送 Redis 通知。未配置、连接失败或已知订阅断线时，服务端按严格模式工作。进程内 EventBus 不参与该链路。租户缓存按最近使用顺序回收空闲快照，加载中的租户不被淘汰。
- **每个管理请求只鉴权一次**。REST 与 gRPC 共享[操作表](internal/transport/controlperm/permissions.go)。旧配置保持已有资源和动作。启用 `auth.control_permissions: unified` 后两种协议使用相同业务权限。未知操作拒绝，拒绝和求值出错均不回退。
- **保持现有决策边界**。`core.Authorizer`、RBAC 索引、CEL 预编译、统一策略集和旧接口继续共存。回滚仅重新发布历史策略集，不恢复角色绑定、托管属性或旧 ABAC。静态权限清单不能替代实时 Check。

[升级步骤、权限表和验收用例](docs/architecture-spec.md#m90)说明如何逐步切换。M9.0 提供草稿校验与按租户查看角色规则的 API，静态页面在 M9.1 交付。

## M11.1 镜像验收

[镜像演练入口](scripts/cluster/rc.py)按摘要启动 RC，运行镜像内的迁移、初始化和服务程序。灰度和长测共享同一套严格授权与审计探针。容灾复用 [PostgreSQL 和 Redis 切换脚本](scripts/cluster/dr.py)，只替换程序的启动和停止方式。所有故障仅作用于本轮临时容器。应用端无需引入流量路由或演练专用接口。

[验收记录和复测步骤](docs/m11-validation.md)区分本地 OCI 与 GHCR、临时内存盘与磁盘卷、同机模拟流量与实际生产流量。全天验收单独复核完整窗口序列、提交号和审计增量。

## M11.0 发行边界

冻结现有 OpenAPI、Proto、生成客户端和授权语义。[契约清单](api/contract.sha256)检查文件集合和内容，路由测试、SDK 契约测试和集群回归继续约束运行行为。产品版本取自 VERSION，数据库版本由迁移工具查询。所有命令在加载配置前处理独立的 `--version`，不会新增 HTTP 或 gRPC 端点。

每个 Linux 架构只编译一次。发行包、Docker 镜像和版本核对使用同一批二进制。验证任务只有读取仓库权限，发布任务仅接收通过验证且与 VERSION 匹配的标签制品。配置、密钥、回归用例和持久数据由部署端管理。[上线与回滚手册](docs/release.md)区分程序、策略和数据库的恢复边界。

## M10.7 属性读取与延迟验收

[服务层](internal/svc/batch_attributes.go)在校验调用方和整批输入后，按租户去重主体键和资源键。[PostgreSQL](internal/repo/dao/attribute.go)在当前连接上用一条查询取回两侧托管属性。两类键独立，读取结果只在请求内共享。属性和策略仍有各自的读取时间。策略快照、请求属性优先级、拒绝规则、版本和审计路径保持原有语义。旧仓储可继续按类型批量读或逐键读。

[运行指标](internal/infra/metrics/metrics.go)区分凭据读取、属性补全、求值和审计写入，采集连接池等待次数与耗时。SLO 逐窗计算从发出请求到响应校验结束的耗时，并把窗口间的停顿计入吞吐。Docker 与 SSH 共用[故障与恢复步骤](scripts/cluster/dr.py)，分别保留容器隔离和独立内核检查。[详细设计](docs/architecture-spec.md#m107)与[实测](docs/m10-slo.md)列明适用范围。

## M10.6 运行验证与故障恢复

生产验证沿用原有授权服务和三个进程的测试集群。测试按窗口汇总吞吐、延迟、审计、RSS、连接和存储，独立的离线工具从成功日志测算预算。压测不写入业务库，服务请求路径无需采样或额外查询。

双机演练用相同的服务二进制和强制确认审计，验证通知中断、停主拒绝、提升、撤权和旧主重建。切换后先确认服务恢复，再恢复同步副本，分别记录两段时间。[详细设计与实测](docs/m10-endurance.md)列出每个阶段的判定条件。

## M10.5 角色展开、通配规则与容量

[角色图](core/rbac/roles.go)保留 Casbin 租户内的直接关系。按照可达性迭代展开，默认不再截断到十层。单次决策的 RBAC、CEL 和统一策略共用本次解析出的角色。角色说明路径仍有独立的诊断上限。[大范围匹配](core/wildcard.go)只合并排序连续、适用范围完全相同且没有时窗和条件的通配允许。需要解释时保留原始位置和未获角色。

[快照管理器](internal/repo/cache/manager.go)在同租户重载合并后申请实例级重建名额。等候期间允许请求取消。加载仍须复核版本和时间边界。按最近使用顺序同时控制租户数和快照记录总数，无法容纳的单一快照用完即释放。已经固定版本的批次不受淘汰影响。

[升级说明与性能数据](docs/m10-capacity.md)列出十层兼容开关、观测指标和容量边界。新旧语义切换时需将业务流量一次切到同配置的节点组。

## M10.4 热点策略与容量边界

[统一策略快照](core/typed.go)先按资源类型、实例、动作找候选。某个范围达到 256 条时才为该租户额外构建主体索引。检查大范围时选取候选较少的一侧，保留角色、混合选择器和通配规则，最终仍由同一套匹配与求值代码决策。两份索引随快照一起替换，旧批次继续读取原版本。

[规模验证记录](docs/m10-scale.md)区分嵌入式检查、快照重建、HTTP 首读、持续负载和三个项目的 RBAC 局部对照。线上容量还取决于实例数、角色分布、条件复杂度和审计写入能力。

## M10.3 审计与发布可靠性

[设计、配置和双机演练](docs/m10-reliability.md)覆盖成功管理变更的事务审计、可选决策同步确认和服务端强制回归。管理写入先检查候选，再在同一 PostgreSQL 事务中保存变更和操作证据，提交后才失效缓存。评审与发布共用场景格式，发布和回滚不信任调用方传来的测试结果。

## M10.2 权限来源与变更评审

[设计与接口](docs/m10-review.md)和[验证记录](docs/architecture-spec.md#m102)按证据来源区分实际决策、管理操作与策略版本。

- **定位拒绝**　[引擎](core/explain.go)只在 `explain=true` 时从实际求值分支收集结构化来源。决策审计保留原始请求模式和标识。旧记录的组合键有歧义时人工选择。复查调用现有 Check，展示历史与当前结果。
- **核对变更**　[管理服务](internal/svc/operation.go)在核对租户后记录操作。[有界队列](internal/svc/audit.go)处理异步决策和失败尝试。M10.3 起，开启审计的 PostgreSQL 成功管理操作随业务事务写入。停机先等待在途请求，再排空队列。队列满或写入失败时累计丢失数。发布历史继续与策略更新同事务保存。
- **评审影响**　[控制台](web/assets/review.js)从变更前后的选择器反查当前绑定和继承。CLI 与控制面共用[场景执行器](internal/scenario/suite.go)，在同一时间点用显式样例分别检查基线与候选草稿。服务端一次批量校验 `system` 租户的读取和评审权限。评审不写线上状态，实际发布和回滚再次鉴权并校验版本。

升级 PostgreSQL 时先运行 [000005 迁移](migrations/20261220000005_audit_review.up.sql)。保留现有组合键、CLI 场景格式和无场景发布路径。

## M10.1 日常权限管理

[设计、权限边界与验收](docs/m10-console.md)以主体授权为入口，关联角色继承、个人例外、资源动作、托管属性、检查与审计。租户和应用凭证沿用控制面服务。资源目录与策略共用同一份可校验、可比较、带版本的草稿。

`GET /api/v1/authz/control-access` 仅反馈当前调用方对已注册 HTTP 管理操作的访问范围。权限来源与真实请求一致，写入时再次鉴权。控制台缺少管理能力时仍能使用决策面。管理能力查询不依赖浏览器持久化或额外的权限表。

## M9.1 管理控制台

[页面入口](web/console.go)通过 `/console/` 提供，由 [templ 组件](web/console.templ)渲染连接表单、导航与布局。HTMX 从 `/console/views/{page}` 获取固定页面片段，Basecoat 样式和 HTMX 脚本随服务编译。固定资源与片段路由进入 OpenAPI 和路由一致性测试，生成 Go 服务端和客户端时跳过 `console` 标签。更新模板后执行 `make templ`，构建和运行服务无需 CDN 或独立前端服务。

[交互逻辑](web/assets/app.js)负责 HTMX 页面片段切换、连接与请求生命周期。[管理页面](web/assets/management.js)和策略工具共用[Basecoat 界面组件](web/assets/ui.js)。[数据转换](web/assets/model.js)负责声明索引、角色影响范围、草稿差异、输入检查和响应兼容。切换页面或租户会取消待处理的页面和数据读取，写入期间冻结操作。HTML 片段不含租户业务数据，HTMX 禁用历史缓存、脚本求值与跨源请求。请求凭证、响应数据和草稿只在当前连接内使用。

管理控制台提供权限矩阵、策略编辑器、授权调试、版本历史与决策审计。浏览器使用与外部调用方相同的 REST 契约。控制面写入仍由 ControlService 负责，授权调试走 Service 与 TenantManager。页面没有数据库访问权限，不解析令牌，也不会根据矩阵结果给请求放行。

```mermaid
flowchart LR
  Matrix[权限矩阵] -->|规则和选择器| Editor[本地草稿]
  Editor -->|只读校验| Validate[Schema 与 CEL]
  Validate -->|审核差异并确认| Publish[带 revision 整体发布]
  History[历史版本] -->|核对并确认| Restore[按版本回滚]
  Publish --> Commit[事务提交并返回新版本]
  Restore --> Commit
  Commit -.->|本机失效与可选广播| Manager[TenantManager]
  Matrix -->|带入资源和动作| Debug[授权调试]
  Debug --> Check[Check / BatchCheck / Simulate]
  Check --> Manager
  Manager -->|按需加载或复用| Snapshot[租户快照]
  Check --> Result[实际决策与解释或条件结果]
```

发布返回的版本表明事务已提交。判断新策略是否参与某次检查，要复核该次决策返回的版本。批次已取得的快照不会中途切换。

详见 [M9.1 架构与交互设计](docs/m9-console.html)和[接口、部署与验收约束](docs/architecture-spec.md#m9)。

## M9.2 多实例一致性与故障处理

每个进程持有自己的租户快照和数据库连接池。所有进程读写同一 PostgreSQL 主库。Redis 只传递失效信号，策略内容、版本与历史仍由数据库管理。

```mermaid
sequenceDiagram
    participant A as 写入实例
    participant DB as PostgreSQL 主库
    participant R as Redis
    participant B as 读取实例
    A->>DB: 校验预期版本，事务写入策略与历史
    DB-->>A: 提交新版本
    A->>A: 失效本机租户快照
    A-->>R: 尝试广播租户与版本
    R-->>B: 使旧快照失效
    alt 严格模式、system 租户、订阅中断或到达边界
        B->>DB: 核对租户状态、版本和时间边界
    else 事件模式且仍在有效期内
        B->>B: 复用未被失效的不可变快照
    end
    opt 冷启动或需要重载
        B->>DB: 只读可重复读事务加载
        B->>B: 编译索引与 CEL
        B->>DB: 复核版本和有效期后才替换快照
    end
```

- **管理权限立即核验**。即使业务租户选用事件模式，`system` 授权也总是核对主库。已开始的操作不会因并发撤权自动中断。
- **数据面按需选择**。默认保留 `strict`。容忍短暂旧读的业务租户可选 `event_driven`。同一批次首次读取租户时固定快照。实际返回的 revision 用于核查本次决策。
- **隔离故障**。数据库写入成功后，调用方取消请求不再直接取消广播。通知失败计入指标，已经提交的写入仍成功。Redis 不参与就绪判断。数据库不可用时实例退出就绪状态，调用方收到错误必须拒绝访问。

[部署、验收和压测数据](docs/architecture-spec.md#m92)说明连接预算、频道隔离、故障恢复、审计边界和复测方式。
