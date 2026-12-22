# authzly 架构与实施规格书（Architecture Spec）

> **定位**：以 `hurry-app` 中已验证的 **RBAC + ABAC (CEL) + Revision 强一致** 方案为内核基线，吸收 `authz-master` 的极简开发体验与 `permission-platform-master` 的企业级多租户治理能力，打造可独立部署、服务多业务系统的统一授权平台（未来 `hurry-app` 亦可通过 SDK 接入 `authzly`）。

---

## 1. 设计目标与工程约束

### 1.1 核心目标
1. **继承已验证内核，绝不推翻重造**：完整保留 `hurry-app` 的多租户 RBAC（含传递继承与 DB 防环触发器）、用户级特权覆盖（`allow`/`deny` + 时间窗）、ABAC (CEL) 引擎（Schema 校验 + `CostLimit` + `deny-overrides` + 在线 `Simulate`）以及 `policy_state` 单调 `revision` 强一致热重载。
2. **升维为独立平台（且严格聚焦授权）**：Authzly 只负责授权，上游（如 Authnly）负责用户身份认证，不签发用户登录令牌或管理登录会话；在此边界下补齐多租户/M2M 应用凭证与限流、业务库解耦（Push + Pull 混合属性）、按租户独立 `revision` 与 Redis 跨实例广播、异步决策审计、Prometheus/OTel 可观测性、控制面自举鉴权（Dogfooding），以及 `plugins/` 与多语言 `sdk/`。
3. **双接入形态与双部署模式**：支持 **Embedded 嵌库模式**（直接导入公开的 `core/` 包，进程内零网络开销）与 **Standalone/Cluster 独立服务模式**（Memory 零依赖快速启动或 PostgreSQL 多实例部署，可选 Redis 通知），业务代码统一面向 `core.Authorizer` 接口编程。

### 1.2 工程与代码规范（KISS 原则）
- 优先复用 Gala 组件（`conf`, `db`, `rdb`, `ginx`, `logger`, `errcode`, `ctxkey`, `lang`）。
- 契约先行：Protobuf (`api/proto/`) 与 OpenAPI 3.0 (`api/openapi/openapi.yaml`) 为单一事实源；严禁手改 `*.pb.go`、`*.gen.go`、`*.mock.go`、`cmd/server/wire_gen.go`。
- 每次变更必须通过 `make api-check`（`buf format/lint` + `TestOpenAPI_MatchesRegisteredRoutes`）、`make test`（`go test -race -count=1 -shuffle=on ./...`）与 `go vet ./...`。
- 安全默认 Fail-Closed：任何策略同步异常、CEL 求值错误、凭证校验失败均返回拒绝或 `503 Service Unavailable`，绝不放行或沿用过期快照。

---

## 2. 总体架构与包边界

```mermaid
flowchart TB
  subgraph Clients["业务接入方 (hurry-app / 微服务 / 前端)"]
    Plugins["plugins/{http,gin,grpc,authnly} (统一面向 core.Authorizer)"]
    SDK["sdk/{go,typescript,python} (gRPC Client)"]
    Admin["控制面调用方 (REST / gRPC)"]
  end

  subgraph Transport["传输与接入层 (internal/transport)"]
    HTTP["rest (Gin + OpenAPI 3.0)"]
    GRPC["grpc (authz.v1 + Health)"]
    AuthMW["M2M 应用凭证认证 + 限流 + 自举鉴权"]
  end

  subgraph Service["用例与领域层 (internal/svc & internal/domain)"]
    DataSvc["数据面服务 (Check / BatchCheck / Simulate / ListPermissions)"]
    ControlSvc["控制面服务 (租户 / 应用 / RBAC / ABAC / 属性管理)"]
    AuditSvc["异步审计服务 (有界队列 -> 批量落库)"]
  end

  subgraph Kernel["公共授权内核 (core/)"]
    Engine["core.Authorizer / *core.Engine (RBAC Casbin v3 + ABAC CEL)"]
  end

  subgraph RepoInfra["仓储与底座 (internal/repo & internal/infra)"]
    Snapshot["internal/repo (DAO + 按租户 Revision 快照缓存 + Pub/Sub)"]
    PG["PostgreSQL (策略 / 角色继承 / Schema / 审计 / policy_state)"]
    Redis["可选 Redis (Pub/Sub Revision 广播)"]
  end

  Plugins -->|Embedded| Engine
  Plugins -->|Remote| SDK
  SDK --> GRPC
  Admin --> HTTP
  Admin --> GRPC
  HTTP --> AuthMW
  GRPC --> AuthMW
  AuthMW --> DataSvc
  AuthMW --> ControlSvc
  DataSvc --> Engine
  DataSvc -.异步.-> AuditSvc
  DataSvc -->|强制审计确认| PG
  ControlSvc -->|受信任回归场景| Engine
  ControlSvc -->|管理变更与操作证据同事务| PG
  ControlSvc --> Snapshot
  Snapshot --> PG
  Snapshot -.递增 revision 后广播.-> Redis
  Redis -.触发本地快照失效.-> Snapshot
  Snapshot -.按租户投影/热重载.-> Engine
  AuditSvc --> PG
```

### 目录与包边界规划

```text
authzly/
├── api/                    # Protobuf 与 OpenAPI 3.0 契约及生成产物
├── cmd/                    # 服务入口（server / migrate / gen/oapi）
├── configs/                # 运行配置
├── core/                   # 公开授权内核（Authorizer 接口、Engine、rbac/、abac/）
├── internal/
│   ├── bootstrap/          # 应用生命周期、TaskRuntime 与 ioc Wire 装配
│   ├── domain/             # 领域实体与共有错误（租户、角色、策略、属性、审计）
│   ├── repo/               # 仓储接口及实现（dao/ PG 投影与事务、cache/ 按租户 Revision 快照与 Pub/Sub）
│   ├── svc/                # 用例编排（数据面、控制面、异步审计）
│   ├── transport/          # 协议适配器（rest/、grpc/），共用 internal/svc
│   └── infra/              # 服务端基础设施（conf/、data/、health/、logger/、keyring/）
├── migrations/             # PostgreSQL Schema 迁移脚本
├── pkg/                    # 跨包通用工具（errno/、httpx/、reqctx/）
├── plugins/                # 业务应用进程内中间件与身份桥接（http/、gin/、grpc/、authnly/）
├── sdk/                    # 远程客户端（go/、typescript/、python/），sdk/go 实现 core.Authorizer
└── examples/               # 端到端示例（embedded/、standalone/、with-authnly/）
```

| 目录 | 职责 | 边界约束 |
| :--- | :--- | :--- |
| `core/` | 公开纯决策内核（`authorizer.go`, `engine.go`, `rbac/`, `abac/`） | 零 Gin/gRPC/DB 依赖；可供外部 Go 应用直接嵌入，与服务端共用同一套求值逻辑 |
| `internal/domain/` | 领域模型、值对象与共有错误 | 纯 Go 类型，不依赖具体数据库驱动或传输层 |
| `internal/repo/` | 仓储接口与内存实现、基于 GORM Gen 的 PostgreSQL DAO (`dao/`)、按 `tenant_id` 隔离的快照缓存与 `revision` 同步 (`cache/`) | 所有控制面写操作必须在同一 DB 事务内递增对应 `tenant_id` 的 `revision` |
| `internal/svc/` | 数据面（`Check`/`BatchCheck`/`Simulate`/`ListSubjectPermissions`）、控制面与异步审计用例 | 统一入参校验、属性合并、调用 `core.Engine` 与非阻塞写审计 |
| `internal/transport/{rest,grpc}/` | Gin HTTP 与 gRPC 协议适配层 | 仅做编解码、错误映射与调用 `internal/svc`，严禁下沉业务规则 |
| `internal/infra/` | 服务端基础设施（`conf/`, `data/`, `health/`, `logger/`, `keyring/`） | 优先复用 Gala 组件；`keyring/` 仅用于 M2M API Key 摘要校验 |
| `internal/bootstrap/` | 进程启停、优雅停机、`TaskRuntime` 与 `ioc/` 直接注册路由/Wire 装配 | `InitHTTP` / `InitGRPC` 直接注册；无隐藏全局状态 |
| `pkg/` | 公共辅助包（`errno/`, `httpx/`, `reqctx/`） | 无业务语义，稳定可复用 |
| `plugins/` | 面向业务应用的进程内中间件（`http/`, `gin/`, `grpc/`）与 `authnly/` 身份桥接 | 仅依赖 `core.Authorizer`；仅 `plugins/authnly` 依赖 Authnly |
| `sdk/` | 多语言远程客户端（`go/`, `typescript/`, `python/`） | `sdk/go` 实现 `core.Authorizer`，零 `internal/` 依赖 |

---

## 3. 核心领域模型与 PostgreSQL Schema（M1 基线）

所有时间戳统一使用 `TIMESTAMPTZ`（UTC 微秒精度），主键采用 `BIGINT GENERATED ALWAYS AS IDENTITY` 或业务可控的 `TEXT`（租户/策略 ID）。

### 3.1 租户、接入应用与策略版本状态

```sql
-- 1. 租户表：多业务隔离根实体，支持独立决策模式
CREATE TABLE authz_tenants (
    id            TEXT PRIMARY KEY,                  -- 如 "system", "hurry-app", "acme"
    name          TEXT NOT NULL,
    decision_mode TEXT NOT NULL DEFAULT 'hybrid_deny_overrides'
                  CHECK (decision_mode IN ('hybrid_deny_overrides', 'rbac_then_abac')),
    status        TEXT NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active', 'disabled')),
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. 接入应用凭证表：借鉴 permission-platform BusinessConfig + authz-master Client Credentials
CREATE TABLE authz_apps (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    key_id        TEXT NOT NULL UNIQUE,              -- 公开前缀，用于索引与日志追踪
    secret_hash   TEXT NOT NULL,                     -- HMAC-SHA256 摘要，绝不明文落库
    hmac_key_id   TEXT NOT NULL,                     -- 签名所用的服务端 keyring ID
    rate_limit    INT  NOT NULL DEFAULT 0,           -- 每秒请求上限，0 表示不限
    status        TEXT NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active', 'revoked')),
    expires_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_authz_apps_tenant ON authz_apps(tenant_id);

-- 3. 按租户维度的策略版本状态表：单调递增 revision，实现租户级零脏读热重载
CREATE TABLE authz_policy_state (
    tenant_id     TEXT PRIMARY KEY REFERENCES authz_tenants(id) ON DELETE CASCADE,
    revision      BIGINT NOT NULL DEFAULT 1,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
```

### 3.2 RBAC 表族（角色、传递继承防环、角色策略、主体角色、主体特权覆盖）

```sql
-- 4. 角色表
CREATE TABLE authz_roles (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    code        TEXT NOT NULL,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    metadata    JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, code)
);

-- 5. 角色包含/继承表（parent_role_id 包含 child_role_id 的全部权限）
CREATE TABLE authz_role_inclusions (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id      TEXT   NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    parent_role_id BIGINT NOT NULL REFERENCES authz_roles(id) ON DELETE CASCADE,
    child_role_id  BIGINT NOT NULL REFERENCES authz_roles(id) ON DELETE CASCADE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, parent_role_id, child_role_id),
    CHECK (parent_role_id <> child_role_id)
);

-- 防环与同租户校验触发器（沿袭 hurry-app hurry_role_inclusion_guard 思路）
CREATE OR REPLACE FUNCTION authz_role_inclusion_guard() RETURNS TRIGGER AS $$
DECLARE
    parent_tenant TEXT;
    child_tenant  TEXT;
    has_cycle     BOOLEAN;
BEGIN
    SELECT tenant_id INTO parent_tenant FROM authz_roles WHERE id = NEW.parent_role_id;
    SELECT tenant_id INTO child_tenant  FROM authz_roles WHERE id = NEW.child_role_id;
    IF parent_tenant IS DISTINCT FROM NEW.tenant_id OR child_tenant IS DISTINCT FROM NEW.tenant_id THEN
        RAISE EXCEPTION 'role inclusion must stay within the same tenant';
    END IF;

    WITH RECURSIVE reachable(role_id) AS (
        SELECT NEW.child_role_id
        UNION
        SELECT ri.child_role_id
        FROM authz_role_inclusions ri
        JOIN reachable r ON ri.parent_role_id = r.role_id
        WHERE ri.tenant_id = NEW.tenant_id
    )
    SELECT EXISTS (SELECT 1 FROM reachable WHERE role_id = NEW.parent_role_id) INTO has_cycle;

    IF has_cycle THEN
        RAISE EXCEPTION 'role inclusion cycle detected: parent=% child=%', NEW.parent_role_id, NEW.child_role_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_authz_role_inclusion_guard
BEFORE INSERT OR UPDATE ON authz_role_inclusions
FOR EACH ROW EXECUTE FUNCTION authz_role_inclusion_guard();

-- 6. 角色权限策略表
CREATE TABLE authz_role_policies (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  TEXT   NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    role_id    BIGINT NOT NULL REFERENCES authz_roles(id) ON DELETE CASCADE,
    resource   TEXT   NOT NULL,                      -- 资源键或 "*"
    action     TEXT   NOT NULL,                      -- 动作或 "*"
    effect     TEXT   NOT NULL DEFAULT 'allow' CHECK (effect IN ('allow', 'deny')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, role_id, resource, action, effect)
);

-- 7. 主体-角色绑定表（支持生效/过期时间窗）
CREATE TABLE authz_subject_roles (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  TEXT   NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    subject_id TEXT   NOT NULL,
    role_id    BIGINT NOT NULL REFERENCES authz_roles(id) ON DELETE CASCADE,
    valid_from TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, subject_id, role_id),
    CHECK (valid_from IS NULL OR expires_at IS NULL OR valid_from < expires_at)
);
CREATE INDEX idx_authz_subject_roles_lookup ON authz_subject_roles(tenant_id, subject_id);

-- 8. 主体直授权限覆盖表（用户级特权 allow/deny，deny 优先级最高，支持时间窗）
CREATE TABLE authz_subject_overrides (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    subject_id TEXT NOT NULL,
    resource   TEXT NOT NULL,
    action     TEXT NOT NULL,
    effect     TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    valid_from TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    reason     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, subject_id, resource, action, effect),
    CHECK (valid_from IS NULL OR expires_at IS NULL OR valid_from < expires_at)
);
CREATE INDEX idx_authz_subject_overrides_lookup ON authz_subject_overrides(tenant_id, subject_id);
```

### 3.3 ABAC (CEL) 与托管属性表族

```sql
-- 9. ABAC 属性 Schema 注册表（用于编译期校验与前端表单生成）
CREATE TABLE authz_abac_schemas (
    id              BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    resource_type   TEXT NOT NULL,                   -- 如 "cms.content", "order", "*"
    subject_schema  JSONB NOT NULL DEFAULT '{}'::jsonb,
    resource_schema JSONB NOT NULL DEFAULT '{}'::jsonb,
    env_schema      JSONB NOT NULL DEFAULT '{}'::jsonb,
    version         INT  NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, resource_type)
);

-- 10. ABAC CEL 策略表（直接存 CEL 表达式，彻底替代规则树表）
CREATE TABLE authz_abac_policies (
    id          TEXT PRIMARY KEY,                    -- ULID 或可读政策 ID
    tenant_id   TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    resource    TEXT NOT NULL,                       -- 资源键或 "*"
    action      TEXT NOT NULL,                       -- 动作或 "*"
    effect      TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    expression  TEXT NOT NULL,                       -- CEL 布尔表达式
    priority    INT  NOT NULL DEFAULT 100,           -- 越小越先求值；deny 始终覆盖 allow
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    version     INT  NOT NULL DEFAULT 1,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);
CREATE INDEX idx_authz_abac_policies_scope ON authz_abac_policies(tenant_id, enabled, resource, action);

-- 11. 托管属性表（Push + Pull 混合模式中的 Pull 存储；单行 JSONB 避免 EAV 多表 JOIN）
CREATE TABLE authz_attributes (
    tenant_id   TEXT NOT NULL REFERENCES authz_tenants(id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL CHECK (entity_type IN ('subject', 'resource')),
    entity_id   TEXT NOT NULL,
    attrs       JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, entity_type, entity_id)
);

-- 12. 异步决策审计表
CREATE TABLE authz_audit_logs (
    id                BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id         TEXT NOT NULL,
    request_id        TEXT NOT NULL DEFAULT '',
    subject_id        TEXT NOT NULL,
    resource          TEXT NOT NULL,
    action            TEXT NOT NULL,
    allowed           BOOLEAN NOT NULL,
    effect            TEXT NOT NULL,
    reason            TEXT NOT NULL,
    matched_policy_id TEXT NOT NULL DEFAULT '',
    latency_us        INT  NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX idx_authz_audit_tenant_time ON authz_audit_logs(tenant_id, created_at DESC);
```

审计表以实际迁移为准。[000004](../migrations/20261220000004_policy_versions.up.sql) 增加租户版本，[000005](../migrations/20261220000005_audit_review.up.sql) 增加请求模式、原始标识、来源和独立的操作表。

---

## 4. 混合决策语义与 CEL 求值规范

### 4.1 属性合并与 `Role-as-Attribute` 注入
一次 `Check(ctx, req)` 在进入 ABAC 求值前，按以下确定性顺序构造 CEL 变量：
1. **Pull 托管属性**：从 `authz_attributes`读取 `(tenant_id, "subject", req.Subject)` 与 `(tenant_id, "resource", req.Resource)`。
2. **属性来源**：认证应用和类型化请求优先使用托管值。兼容模式和字段级规则见 M5/M6。
3. **系统保留字段注入**：
   - `subject.id = req.Subject`（由内核强制写入）
   - `subject.roles = []string{...}`（主体在当前租户下**经传递继承展开后的全部有效角色 code**，借鉴 `permission-platform` 的 `Role-as-Attribute`）
   - `resource.id = req.Resource`
   - `tenant = req.TenantID`、`action = req.Action`

### 4.2 决策真值表与两种租户模式

所有 RBAC 判定均严格遵循：**主体显式 Deny > 主体显式 Allow > 角色（含继承）Deny > 角色（含继承）Allow > 默认 Deny**，且仅纳入满足 `valid_from <= db_now < expires_at` 的有效记录。

| 租户模式 | 执行流程 | 适用场景 |
| :--- | :--- | :--- |
| **`hybrid_deny_overrides`（默认）** | 1. 计算 RBAC 判定（`rbacAllowed` / `rbacExplicitDeny`）<br>2. 执行作用域匹配的 ABAC (CEL) 策略（`deny-overrides`）<br>3. 若 `rbacExplicitDeny` 或 ABAC 命中 `deny` → **`DENY`**<br>4. 若 ABAC 命中 `allow` 或 `rbacAllowed` → **`ALLOW`**<br>5. 否则 → **`DENY` (`default deny`)** | 允许 ABAC 独立授予细粒度对象权限（如文档 Owner 可编辑），同时任一层显式 Deny 一票否决 |
| **`rbac_then_abac`** | 1. 先计算 RBAC 判定；若 `false` 直接短路返回 **`DENY`**<br>2. 若该作用域无任何启用中的 ABAC 策略，直接返回 **`ALLOW`**<br>3. 否则执行 ABAC 求值：必须未命中 `deny` 且命中至少一条 `allow` 才返回 **`ALLOW`** | 严格的企业级收窄模式（RBAC 粗筛 + ABAC 细判） |

### 4.3 CEL 安全护栏
- **编译期强校验**：控制面保存 `abac_policies` 前必须调用 `Evaluator.Validate(expr)`，验证语法合法且输出类型严格等于 `cel.BoolType`。
- **可选属性规范**：推荐在表达式中使用 `has(resource.field) && resource.field == ...` 防止缺失键触发运行时错误；任何运行时求值错误一律按 **Fail-Closed** 处理并返回错误。
- **DoS 防护**：固定开启 `cel.OptOptimize`、`cel.OptTrackCost` 与 `cel.CostLimit(10000)`，已发布的规则直接引用构建时生成的 `cel.Program`。

---

## 5. 按租户 Revision 强一致与分布式热重载机制

直接沿袭并升维 `hurry-app` 的 `iam.Enforcer` 状态机，将其从单全局升级为**按 `tenant_id` 分片管理的 `TenantManager`**：

1. **写路径事务协议**：
   - 控制面任何修改 `authz_roles`、`authz_role_inclusions`、`authz_role_policies`、`authz_subject_roles`、`authz_subject_overrides`、`authz_abac_policies` 的操作，必须在**同一个 PostgreSQL 事务**中执行：
     ```sql
     UPDATE authz_policy_state
     SET revision = revision + 1, updated_at = now()
     WHERE tenant_id = $1
     RETURNING revision;
     ```
   - 事务提交后先在本地使对应租户的缓存失效，再按需向 Redis Pub/Sub 频道（默认 `authz:policy:changed`） 发布 `{tenant_id, revision}`。

2. **租户快照的读取和发布**
   - 每个 `tenantSlot` 用原子指针保存引擎、版本、下次生效或失效边界及上次校验时间。读取快照不会持有重载锁。用容量为 1 的通道串行化同租户构建，等待者可取消。拿到构建权后先复查其他请求是否已经完成发布。
   - 首次读取和失效后通过只读事务投影策略，编译完成后向仓储复查版本与时间边界，再用 CAS 发布。更高版本的通知或版本为 0 的强制失效会以无引擎的快照替换指针，使并发构建无法覆盖失效信号。新快照的版本不得低于已知版本。连续三次过期返回 `ErrPolicyStale`。读取或编译失败立即返回错误。
   - 独立服务的 `BatchCheck` 为每个租户选择一次快照。冷启动或策略变更仍需要构建后的复查。普通 `Check` 每次独立获取。

3. **一致性配置**
   - 默认 `strict` 在读取已有快照时查询租户状态、数据库时间和 revision。事务提交后发出的通知只用于加快失效。
   - `system` 租户固定执行严格校验。业务租户使用 `event_driven` 时由后台任务订阅 Redis，断开后重试。到达 `nextBoundary` 或兜底间隔（默认 1 秒）时重新向仓储校验。校验通过才刷新本地时间。尚未收到订阅确认或检测到断线时执行严格校验。通知丢失或网络中断尚未被发现时，其他实例可能在兜底间隔内使用旧版本。要求每次调用都核验撤权的服务应保持 `strict`。

---

## 6. 双协议 API 契约规范（Proto + OpenAPI 3.0）

所有 REST 路由必须在 `api/openapi/openapi.yaml` 声明，并受 `TestOpenAPI_MatchesRegisteredRoutes` 守卫。

### 6.1 数据面 API（已落地基础，M2 补齐 `ListSubjectPermissions` 与 `Explain`）

| 能力 | HTTP REST | gRPC (`authz.v1.AuthzService`) | 说明 |
| :--- | :--- | :--- | :--- |
| 单次鉴权 | `POST /api/v1/authz/check` | `Check(CheckRequest)` | 支持 `explain: true` 返回命中轨迹 |
| 批量鉴权 | `POST /api/v1/authz/batch-check` | `BatchCheck(BatchCheckRequest)` | 单次上限 100 条 |
| 策略试算 | `POST /api/v1/authz/simulate` | `Simulate(SimulateRequest)` | 不落库编译并求值 CEL |
| 主体有效权限 | `GET /api/v1/authz/subjects/:id/permissions` | `ListSubjectPermissions` | 展开继承角色与覆盖，供前端菜单/按钮渲染 |

### 6.2 控制面 API（M2 新增，挂载于 `/api/v1/admin/...` 与 `authz.v1.ControlService`）

- **租户与应用**：`POST/GET/PATCH /api/v1/admin/tenants`、`POST/DELETE /api/v1/admin/tenants/:tid/apps`（创建时仅返回一次明文 `key_id.secret`）。
- **RBAC 管理**：
  - 角色：`POST/GET/PATCH/DELETE /api/v1/admin/roles`
  - 继承：`POST/GET/DELETE /api/v1/admin/role-inclusions`（成环返回 `409 Conflict`）
  - 角色策略：`POST/GET/DELETE /api/v1/admin/roles/:id/policies`
  - 主体角色：`POST/GET/DELETE /api/v1/admin/subject-roles`
  - 主体特权覆盖：`POST/GET/DELETE /api/v1/admin/subject-overrides`
- **ABAC 管理**：
  - Schema：`PUT/GET /api/v1/admin/abac-schemas/:resource_type`
  - 策略：`POST/GET/PATCH/DELETE /api/v1/admin/abac-policies`（保存前强制 CEL 校验，失败返回 `400`）
- **托管属性**：`PUT/GET/DELETE /api/v1/admin/attributes/:entity_type/:entity_id`
- **审计查询**：`GET /api/v1/admin/audit-logs`（按 `tenant_id`、`subject_id`、`effect`、时间范围分页查询）

### 6.3 认证与自举鉴权（M3）
- **调用方认证**：支持 `Authorization: Bearer <key_id>.<secret>`（验证 `authz_apps.secret_hash`）与 `X-Tenant-ID` 绑定校验（防止越权跨租户调用）。
- **自举（Dogfooding）**：服务首次迁移/引导时创建内置 `system` 租户与 `platform_admin` 角色，所有 `/api/v1/admin/*` 与 `ControlService` 请求由 Authzly 的 `system` 租户执行权限检查。需要多项权限的操作在同一快照上一起核对。

---

## 7. 异步审计、可观测性与 `sdk/go` 设计

### 7.1 事务审计与异步队列

- [M10.3](m10-reliability.md) 将开启审计时 PostgreSQL 的成功管理写入和操作记录置于同一事务。决策使用 required 时单次或整批等待数据库确认。以下队列说明适用于异步决策和失败尝试。
- [采集器](../internal/svc/audit.go)共用容量默认为 4,096 的队列。后台任务每 500 ms 或攒满 100 条时按类型分批写入 `authz_audit_logs` 与 `authz_operation_logs`。
- 队列满、关闭、写入未确认时递增 `authz_audit_dropped_total`。停机先等待请求，再排空队列。详见 [M10.2 的故障边界](m10-review.md#升级与可靠性)。

### 7.2 Prometheus 核心指标
- `authz_check_total{tenant, effect, reason}`（Counter）
- `authz_check_duration_seconds{tenant}`（Histogram）
- `authz_policy_reload_total{tenant, status}`（Counter）
- `authz_audit_dropped_total`（Counter，含落库未确认记录）
- `authz_audit_blocked_total`（Counter，强制审计未确认导致失败的请求数）
- `authz_policy_publish_errors_total`（Counter，提交后通知失败）
- `authz_policy_subscriptions`（Gauge，已确认的 Redis 订阅数）

### 7.3 `sdk/go` 接入形态（M4）
目标：让 `hurry-app` 或任意 Go 微服务在 10 行代码内接入 `authzly`：

```go
client, err := authzsdk.New(
    authzsdk.WithTarget("127.0.0.1:9090"),
    authzsdk.WithAPIKey(os.Getenv("AUTHZLY_API_KEY")),
    authzsdk.WithTenant("hurry-app"),
)
// Gin 路由一行接入
r.POST("/api/cms/contents/:id", authzsdk.GinMiddleware(client, "cms.content", "update"), handler.Update)
```

---

## 8. 分阶段实施计划与验收清单

### Milestone 1：多租户持久化与按租户 Revision 强一致底座
- **任务清单**：
  1. 新增 `migrations/20261220000001_init_authz_schema.{up,down}.sql`（含上述 12 张表与 `authz_role_inclusion_guard` 触发器）。
  2. 在 `internal/domain/` 定义多租户领域实体；在 `internal/repo/` 定义仓储接口与内存实现；在 `internal/repo/dao/` 实现 PostgreSQL 策略投影与 `nextBoundary` 查询；在 `internal/repo/cache/` 实现按 `tenant_id` 隔离的快照、Revision 比对、Redis Pub/Sub 通知接口与实现、失效处理与 Fail-Closed 重载。
  3. 保留纯内存实现支持无 DB 单测、Embedded 模式与 Standalone 体验模式。
  4. 编写 PostgreSQL 集成测试（`-tags=integration`）：验证角色传递继承、成环触发器拦截、时间窗生效/过期边界、并发修改与热重载无脏读。
- **验收标准**：`make migrate-up` 成功；单元测试与集成测试在 `-race` 下 100% 通过。

### Milestone 2：增强混合决策引擎 + 控制面双协议 API
- **任务清单**：
  1. 在 `core/` 实现 `Role-as-Attribute`（自动展开并注入 `subject.roles`）、`rbac_then_abac` 租户模式、`Explain` 轨迹与 `ListSubjectPermissions`。
  2. 扩展 `api/proto/authz/v1/control.proto` 与 `api/openapi/openapi.yaml`，运行 `make buf` 与 `make openapi`。
  3. 在 `internal/repo/`、`internal/svc/` 与 `internal/transport/{rest,grpc}/` 实现控制面 CRUD，确保所有写操作同事务递增 `revision` 并发布广播。
  4. 在 `internal/bootstrap/ioc/` 注册控制面路由/服务，更新 Wire 并通过 `TestOpenAPI_MatchesRegisteredRoutes`。
- **验收标准**：`make api-check`、`make test`、`make build` 全绿。

### Milestone 3：异步审计、M2M 应用认证与自举鉴权
- **任务清单**：
  1. 复用 `hurry-app` 风格实现 `internal/infra/keyring/`（HMAC 密钥轮换与摘要验证）。
  2. 在 `internal/transport/` 实现 `authz_apps` M2M API Key 认证中间件（HTTP + gRPC 拦截器）与按应用限流。
  3. 在 `internal/svc/` 与 `internal/repo/` 实现异步审计收集器（`bootstrap.TaskRuntime` 批量落库 + 优雅停机刷盘）与 Prometheus 指标端点。
  4. 实现 `system` 租户初始化与控制面自举鉴权。
- **验收标准**：未认证/越权控制面请求 100% 被拒；停机时审计缓冲队列完整落盘；`go test -race` 全绿。

### Milestone 4：`sdk/`、`plugins/` 与多模式接入示例
- **任务清单**：
  1. 实现 `sdk/go`（实现 `core.Authorizer` 的 gRPC Client、重试/超时控制、M9.0 起移除本地决策缓存）以及 `plugins/{http,gin,grpc,authnly}`。
  2. 支持 `configs/config.yaml` 配置 `storage.driver: memory|postgres` 切换 Standalone 与 Cluster 模式。
  3. 提供 `examples/{embedded,standalone,with-authnly}` 端到端接入示例与基准压测。
- **验收标准**：Embedded 与 Standalone 模式共享同一组 `core.Authorizer` 契约测试；示例完整跑通 Check/BatchCheck/Simulate 链路，内存命中路径 P99 < 1ms。

<a id="m5-m6"></a>
## 9. M5 与 M6 的实现契约

### M5 决策和输入边界

- Casbin 匹配结果保留 Allow、Deny、NotApplicable。未命中时可由独立 ABAC 授权，显式拒绝则直接终止。主体直接允许仍可覆盖角色拒绝，ABAC 显式拒绝仍有否决权。
- 服务层以已认证 Caller 为租户边界，普通应用省略租户时使用绑定值，显式冲突返回 Forbidden。system 的跨租户能力只适用于已认证系统应用，控制面仍需通过系统租户鉴权。批量先检查所有租户，再读取托管属性。无 Caller 时保留旧的单机用法。
- Check、BatchCheck 和 Simulate 共享属性准备。主体和资源的 id、kind 由请求标识决定，subject.roles 由引擎展开，env.time 使用服务端 UTC 时间。普通 M2M 请求的同名托管属性优先，可信本地旧请求保留 Push 覆盖行为。未托管的请求字段只应由可信业务服务生成。
- Simulate 仍允许传统请求提供部分输入，校验表达式而不作最终授权。权限列表只描述静态 RBAC 权限，不替代 Check。

### M6 资源目录和统一策略

每个租户有一个 PolicySet。通过 GET/PUT /api/v1/admin/policy-set 或 ControlService.GetPolicySet、ReplacePolicySet 读取和整体替换。发布时传入读取到的 revision，版本过期返回冲突。资源和策略共同校验、原子发布。空的 resources 和 policies 数组可清空集合。嵌入式应用调用 core.Engine.ReplacePolicySet。示例请求体如下。

```json
{
  "tenant_id": "acme",
  "revision": 1,
  "policy_set": {
    "resources": [{
      "kind": "cms.article",
      "actions": ["edit", "read"],
      "resource_schema": {
        "owner_id": {"type":"string", "source":"managed", "required":true},
        "status": {"type":"string", "required":true, "enum":["draft","published"]}
      }
    }],
    "policies": [{
      "id": "editor-draft", "effect":"allow", "enabled":true,
      "subjects":[{"kind":"role","id":"editor"}],
      "resources":[{"kind":"cms.article","id":"*"}],
      "actions":["edit"],
      "condition":"resource.owner_id == subject.id && resource.status == 'draft'"
    }]
  }
}
```

先给 `user:alice` 绑定 editor，给 `cms.article:42` 写入托管 `owner_id="alice"`。再通过 GET 获取最新版本，用实际值替换示例中的 revision 后执行 PUT。检查时传入以下数据。

```json
{"tenant_id":"acme","subject_kind":"user","subject":"alice","resource_kind":"cms.article","resource":"42","action":"edit","resource_attrs":{"status":"draft"}}
```

- Kind 允许字母、数字、点、下划线和连字符，用点划分业务命名空间。role 仅用于主体选择器。两个 kind 必须一起提供。旧请求不会按分隔符自动拆分。
- 资源目录注册有效动作与 subject_schema、resource_schema、env_schema。类型化请求只接受已声明的业务属性。字段可指定 string、int、number、bool、字符串枚举和 required。source 可为 managed 或 request。省略时优先托管，overridable 可显式允许覆盖。环境字段只来自请求和系统。旧 ABAC Schema 接口继续兼容，类型化策略使用随集合发布的 Schema，避免跨版本读取。
- 统一策略选择器必须非空。资源类型必须注册，实例和动作可用整段 `*`。同一规则中每类选择器至少命中一项且 CEL 条件成立才匹配。优先级按 priority、id 升序，拒绝优先，valid_from 包含起点，expires_at 排除终点。未启用的规则不参与求值。类型化请求不回退到传统允许，严格模式还需满足原有 RBAC 和 ABAC 门槛。
- PostgreSQL 在 authz_policy_state 增加 policy_set JSONB，和 revision 在同一条条件更新中发布。在同一 MVCC 快照中装载策略。旧行初始化为空集合。先运行 make migrate-up，再部署服务端，最后启用类型化客户端。旧服务端会忽略新增字段，不能接收类型化流量。回滚前停用类型化流量并导出集合，down 迁移会删除集合列。旧角色、覆盖及 CEL 策略表保持原状。


### 升级验证

1. 先部署迁移。旧策略继续使用原来的表和不透明 ID。Go 代码使用具名字段构造 `core.Request`，或使用 `core.NewRequest`。使用位置参数的旧结构体字面量需改为具名字段。
2. 所有节点升级完成后再开启类型化流量。Check 和 BatchCheck 每项响应及成功的 Simulate 响应都用 `typed: true` 确认已识别类型。使用 HTTP 或自行生成的 gRPC 客户端时，发送类型化请求后必须校验该标记。Go SDK 已内置该校验，旧服务端无法确认时返回 `ErrTypedUnsupported`。
3. M5 会收紧旧请求的授权结果。部署前检查过去依赖角色拒绝被属性允许覆盖、请求覆盖托管字段、伪造保留字段或跨租户访问的规则。按租户在预发布环境重放允许、拒绝、错误和时间边界用例。
4. 发布使用整个租户的 revision，角色等其他策略变更也会使旧版本失效。遇到 HTTP 409 或 gRPC AlreadyExists 时，重新读取、合并并审核变更后再发布。GET 返回的集合只包含统一策略，不会隐式迁移已有 RBAC 与 ABAC 记录。

<a id="m7"></a>
## 10. M7 策略索引、预编译和批量授权

### 读写路径

1. 控制面继续校验、提交并递增租户 revision。PostgreSQL 保存规则源数据，CEL 程序和索引只存在于进程内。旧表、请求格式和 SDK 接口保持不变。
2. 每个租户在首次访问、版本变化、收到失效通知或到达角色有效期边界时加载完整投影。构建私有引擎，生成索引和 CEL 程序，最后复查数据源版本、时间边界与失效状态。只有全部通过才原子替换租户快照。已开始的读操作持有旧引用直至结束。数据库访问和编译不持有读锁。
3. 同租户重载合并，等待者可响应上下文取消。新版本无法编译、读取失败或连续三次发现变化时拒绝访问。失效信号不能被并发发布覆盖。默认 strict 模式每次独立检查都核对版本。event_driven 模式接收 Redis 通知，兜底间隔到期时校验，时间边界优先。
4. 嵌入式应用保留增量 RBAC 写接口以及 ABAC 和统一策略集的替换接口。每份规则集合先完整构建再发布。多次独立写入不构成跨模型事务。独立服务把全部模型连同租户版本作为一个发布单元。

### 索引与决策不变量

| 模型 | 候选键 | 求值要求 |
| --- | --- | --- |
| RBAC | 租户、资源、动作，主体覆盖另按租户和主体分组 | 资源和动作取精确与通配组合。角色关系沿用 Casbin 域模型，主体覆盖优先级不变 |
| ABAC | 租户、资源键、动作 | 空字段与星号均为通配。最多合并八个有序列表 |
| 统一策略 | 租户内资源类型、实例 ID、动作 | 类型和合法动作先查目录。精确、通配选择器重叠时同一规则只求值一次 |

ABAC 和统一策略索引存储排序后的规则序号。按 priority、ID 和稳定顺序归并，保留第一条允许，遇到拒绝或求值错误立即终止。不可将全部拒绝提前，避免改变错误、轨迹和计数。CEL 在快照构建时按表达式去重并编译，保留布尔类型、上下文取消和成本上限。每份 ABAC 或统一策略集独立编译。动态 Simulate 使用单独的 256 项缓存，容量耗尽后清空再写入，淘汰不影响已发布规则。

统一策略的资源数与动作数乘积超过 256 时，仅按资源建立索引，候选规则再核对动作，避免索引条目随两组选择器的乘积增长。查询成本取决于候选数量。全通配、集中命中同一资源或复杂角色关系仍可能需要大量求值。M10.5 起 RBAC 按租户展开 Casbin 中的直接关系，索引复现当前 `model.conf` 匹配器和拒绝优先语义。调整模型时须同步维护索引和 [Casbin 对照测试](../core/rbac/index_test.go)。

### 批量语义

- 先校验整批调用方、租户和请求，再按租户、实体类型、实体 ID 去重托管属性。PostgreSQL 通过 GORM Gen 和当前请求连接执行集合查询。只实现旧 AttributeStore 的仓储按唯一键回退。属性缺失与读取失败分别处理。
- 按原始顺序求值，首次遇到租户时取得快照。单批中同一租户固定该版本，后续请求重新按一致性模式校验。不同租户独立选取版本。托管属性读取与策略读取没有跨库事务保证。角色窗口按租户快照装载和校验时刻确定，统一策略窗口与 env.time 仍逐项取值。
- 批内只复用策略和可信输入。每项保留独立的 Push 属性、CEL 条件、Explain、审计和结果。未知或停用租户仍为拒绝，求值和同步失败整批返回错误。服务端保留 1–100 项限制。

### 兼容与验证

- M7 不需要额外迁移、客户端升级或数据回填。旧 `AttributeStore` 保持原接口。可选的 `BatchAttributeStore` 以实体 ID 为键，缺失项不入结果集。带调用方的老请求仍由托管值覆盖同名 Push 字段，未绑定调用方的老请求保持 Push 优先。类型化请求由 Schema 选择可信来源。
- 嵌入式 `Engine.BatchCheck` 固定决策模式与 ABAC 快照，首次需要某租户的类型化策略时固定该策略集。RBAC 增量接口继续逐次加锁，批中可能看到并发的 RBAC 写入。需要跨模型一致发布时，构建完整新引擎后替换应用持有的引用，或使用独立服务。
- [批量读取测试](../internal/svc/batch_attributes_test.go)验证单租户 100 项在原批量接口上读取两次，在 M10.7 合并接口上读取一次。[快照测试](../internal/repo/cache/publication_test.go)覆盖按租户复用、重载期间撤权、等待取消及编译失败。独立服务的热快照在严格模式下每批每租户一次版本检查。缓存不会复用最终决策。

### 性能基准

同一台 Apple M4 Pro，darwin/arm64，Go 1.27.3，单核。将相同基准放入 M7 开始前保留的 M5/M6 工作区副本与实现后的代码，分别运行 10 次，使用 benchstat 比较中位数。单次检查只命中一条规则，规则数量差异来自无关资源。发布测试包含编译和索引构建。批量使用内存仓储、同一主体和 100 项输入，包含属性补全、决策及服务层观测，不包含网络或真实数据库往返。

| 操作 | M7 前 | M7 后 | M7 后每次分配 |
| --- | ---: | ---: | ---: |
| RBAC 检查，10 条 | 9.735 µs | 1.544 µs | 1.24 KiB |
| RBAC 检查，10,000 条 | 5,873.137 µs | 1.542 µs | 1.24 KiB |
| ABAC 检查，10 条 | 6.530 µs | 2.859 µs | 3.22 KiB |
| ABAC 检查，10,000 条 | 64.730 µs | 2.754 µs | 3.22 KiB |
| 统一策略检查，10 条 | 6.940 µs | 3.421 µs | 3.41 KiB |
| 统一策略检查，10,000 条 | 115.256 µs | 3.188 µs | 3.41 KiB |
| 发布 1,000 条共用同一 CEL 的规则 | 24,287.2 µs | 355.6 µs | 299.4 KiB |
| 批量检查，1 个资源 | 775.3 µs | 356.4 µs | 389.8 KiB |
| 批量检查，100 个资源 | 791.3 µs | 411.6 µs | 445.6 KiB |

另将两版测试二进制按每轮 400 ms 交替运行 10 次，批量分配量分别稳定下降 44.53% 和 36.59%。交替运行的耗时波动较大，100 个不同资源的耗时差异未达到显著水平（p = 0.063）。以上时间只描述本机样本，不能推算线上吞吐。每次分配量包含短期分配，不代表常驻索引大小。发布时新旧快照可能同时占用内存。

在两份工作区分别运行以下命令，保留输出后用 `benchstat before.txt after.txt` 对照。

```sh
go test -p 1 -run '^$' -bench 'Benchmark(IndexedCheck|PublishSharedCEL|BatchCheck|Engine_Check)' -benchmem -benchtime=200ms -count=10 -cpu=1 ./core ./internal/svc
```

<a id="m8"></a>
## 11. M8 策略治理与 Policy as Code

### 版本与审计

- 保留现有 PUT 和 ReplacePolicySet。租户 revision 仍由所有策略写入共享。历史以租户和发布时的 revision 为键，允许版本号跳跃。迁移为存量租户保存当前内容，新租户建立初始版本。版本列表只返回元数据，读取单版才返回完整文档。
- PostgreSQL 在初始化或写入 policy_set 时由触发器保存快照，覆盖滚动升级期间的旧写入。新版写入在同一事务补齐事件类型、回滚来源、认证主体和请求 ID。提交失败不产生历史或失效通知。内存模式在同一写锁内追加私有副本，重启后不持久化。
- 回滚必须指定当前 revision 和更早的目标版本。服务在调用方租户范围内读取目标，按现行规则验证，使用当前 revision 作条件写入并产生更大的版本号。缺失版本返回 404，版本冲突返回 409，错误时不改当前状态。回滚不重放独立 RBAC、旧 ABAC、角色关系或属性数据。
- 发布历史记录成功的状态转换，与可选异步决策审计分开。操作者取自认证上下文，不接受请求体指定身份。未认证的本地调用、迁移基线与旧节点写入均不推断操作者。历史按租户隔离，包含策略原文，沿用管理面鉴权。当前不自动删除历史。
- Check 和 BatchCheck 返回决策实际读取的租户 revision，决策审计记录同一值。该版本可以在两次统一策略发布之间变化。查找适用的统一策略集时取不大于它的最新历史记录。无快照、旧服务和嵌入式引擎用 0 表示未知。Explain 仍由 explain 开关启用，在原有 trace 上增加条件结果和最终原因，限制细节数量，不额外返回 CEL 原文或业务属性值。保留原有主体、资源标识和角色列表。关闭时不为解释重新求值。

### 接口

| REST（相对 /api/v1/admin/policy-set） | ControlService | 含义 |
| --- | --- | --- |
| GET /versions | ListPolicyVersions | 按 revision 倒序，before 为排他上界，limit 默认 20，最大 100 |
| GET /versions/{revision} | GetPolicyVersion | 单版元数据和 policy_set |
| POST /rollback | RollbackPolicySet | 输入 tenant_id、revision、target_revision，返回新 revision |

兼容模式下 REST 使用 control.policy_set 的 get、put、post 权限。gRPC 使用 control.grpc 及相应方法权限。调用方租户规则与 M5 一致。升级先执行迁移 20261220000004_policy_versions，再部署新服务，最后启用新接口。旧客户端可继续发布。回退服务可保留迁移，执行 down 前须导出历史，down 会删除版本历史和审计版本列，保留当前策略集。

### 策略文件与验证

authzctl policy 使用目录内的 policy.json 和 tests.json。policy.json 与既有 PUT 文档同形。validate 离线编译，test 在独立引擎运行声明的允许和拒绝场景，diff 与指定租户线上当前集合按资源类型和策略 ID 比较，并输出本地测试中结果或命中策略发生变化的场景。apply 校验并运行随附测试后使用文件中的期望版本发布。冲突时由用户审查并更新版本，工具不自动重试覆盖。测试使用显式角色和属性夹具，不查询线上身份或业务数据。变更审批由 Git 工作流承担。不同环境或租户可分别验证，服务端不自动分流流量。

- [policy.json](../examples/policies/policy.json) 必须显式填写 tenant_id、revision 和 policy_set 内的两个数组。只接受单个 JSON 文档。测试用例必须给出 name、类型化主体与资源、action 和布尔 allow，可选 matched_policy_id。测试数据里的 bindings、managed_subject、managed_resource 仅用于离线运行。预期拒绝时发生求值错误仍判为测试失败。
- `test` 要求 [tests.json](../examples/policies/tests.json) 存在且至少有一个场景。diff 和 apply 在文件存在时使用它。diff 的 changes 是增删改清单，scenario_count 是参与比较的本地场景数（缺少文件时为 0），scenario_changes 是样例影响，未注册类型、Schema 不符或求值失败记为 error。候选预期不符时，scenario_failures 单独列出失败名称，即使结果前后相同。结果只覆盖这些样例，角色、托管属性和时间窗口仍需在目标环境验证。apply 不上传夹具，也不根据 diff 结果自动更新 revision。
- AUTHZLY_URL 指向服务根地址，回环地址可用 HTTP，其他地址要求 HTTPS。AUTHZLY_API_KEY 仅通过 Bearer 头发送，客户端不跟随重定向。策略文件中不要放密钥。命令成功在标准输出返回 JSON，失败写入标准错误并以非零状态退出。
- 通过 X-Request-ID 或 gRPC 元数据 x-request-id 可传入不超过 128 字节的关联 ID。审计主体来自认证应用标识，与请求关联 ID 分开。版本列表不返回策略正文。历史记录随发布累积，部署前评估容量和访问权限。
- 解释只采集实际求值路径。RBAC 直接授权、主体覆盖及角色授权分别显示 direct、override、role。只有角色授权需要额外查找继承路径，最多探索 256 个节点，截断后保留授权角色。明细限 64 步，超出时标注省略并保留最终结论。决策不依赖解释。历史版本和 Explain 都无法还原过去的业务属性。
- 仅实现 PolicyAdminStore 的适配器仍可发布策略。自定义适配器需要实现可选的 PolicyVersionStore 才能提供历史和回滚。旧服务端不会提供版本字段，Go SDK 读取为零。已有 Go 调用方构造 core.Decision 时应使用具名字段。生成的控制面服务接口新增三个方法，自定义 gRPC 服务可嵌入 UnimplementedControlServiceServer。

### 回滚操作示例

假设 acme 当前租户 revision 为 12，已有策略集版本 8。先用 GET /api/v1/admin/policy-set/versions/8?tenant_id=acme 核对目标，再向 POST /api/v1/admin/policy-set/rollback 发送以下文档。

```json
{"tenant_id":"acme","revision":12,"target_revision":8}
```

成功后返回 revision 13。新记录的 operation 为 rollback，source_revision 为 8。若中途有人修改策略，必须重新读取当前版本再决定是否回滚。API 不提供对历史条目的修改或删除操作。

### 性能验证

在 Apple M4 Pro、darwin/arm64、Go 1.27.3 上使用单核、10 轮样本和 benchstat 中位数。Explain 对照使用 M8 开始前的 M7 副本和同一测试代码交替执行。其余项目为新增基准。内存仓储和本地文件测试不包含网络或 PostgreSQL 往返。

| 操作 | 中位耗时 | 每次分配 |
| --- | ---: | ---: |
| 10 条 ABAC 条件，关闭解释 | 9.73 µs | 9.34 KiB |
| 10 条 ABAC 条件，开启解释 | 12.97 µs | 11.08 KiB |
| 1 万条版本记录中取 20 条元数据 | 0.79 µs | 2.25 KiB |
| 1 万条版本记录中读取单条详情，含一条规则 | 5.80 µs | 704 B |
| 重新验证、复制并回滚一条规则 | 65.43 µs | 15.77 KiB |
| 比较 1,000 条策略，其中一条变化 | 0.71 ms | 191.3 KiB |
| 读取并校验 1,000 条共享条件的策略文件 | 4.02 ms | 2.30 MiB |

关闭 Explain 的 M7 基线为 9.63 µs，差异不显著（p = 0.424），每次均为 173 次分配。开启后对应基线为 10.32 µs，逐条条件解释使耗时增加约 26%。角色路径功能完成后再次单独运行同一 ABAC 基准，关闭与开启时分别为 18.84 µs（±69%）和 17.16 µs（±25%），分配次数与此前相同。独立复测受机器负载影响较大，不宜据此比较开关快慢。详情读取和 diff 样本波动也较大，不作为容量承诺。可在仓库根目录复测。

```sh
go test -run '^$' -bench '^BenchmarkExplain$' -benchmem -benchtime=250ms -count=10 -cpu=1 ./core
go test -p 1 -run '^$' -bench '^Benchmark(PolicyValidation|PolicyDiff|VersionHistory|PolicyRollback)$' -benchmem -benchtime=200ms -count=10 -cpu=1 ./internal/svc ./cmd/authzctl
```

<a id="m90"></a>
## 12. M9.0 收敛与升级

### 一致性

| 条件 | 行为 |
| --- | --- |
| strict | 每次检查通过仓储校验版本与下一时间边界。数据库错误时拒绝。Redis 可省略。混合部署中写节点仍应配置 Redis，以加速事件模式读节点失效。 |
| event_driven | 收到订阅确认后才复用短期快照。丢失通知或尚未发现网络分区时，仍有最长一个兜底周期的旧读窗口。断线后直到重新订阅，或启动时 Redis 不可用，改为严格校验。启动时未创建通知器的节点重启后重新连接。 |
| SDK | 重新编译接入方即可生效。旧版二进制应先将缓存 TTL 设为零。升级后单次、批量、解释查询都访问服务端，注意请求量和应用限流。 |
| 批量与并发 | 每租户每批固定一次快照。策略更新不追溯已经取得快照的请求。首次加载失败不缓存空项。 |

独立服务默认缓存上限为 1024 个租户，可在 [M10.5 配置](m10-capacity.md)中调整，按最近使用顺序回收。正在校验或重载的槽位不参与淘汰，并发冷启动时可临时超出上限。之前建立的批次可以继续引用其原有不可变快照。指标对前 1024 个租户单独计数，超出后合并到 `__overflow__`，审计中的租户 ID 仍保留原值。

### 管理权限迁移

旧配置缺省为 `auth.control_permissions: legacy`。REST 兼容首段资源与 HTTP 动词，校验沿用发布的 put。gRPC 兼容 `control.grpc` 加方法名。新部署推荐 unified。两种模式都对未登记的操作关闭访问，不尝试第二套权限。

| unified 资源 | 动作 | 范围 |
| --- | --- | --- |
| control.policy | read、validate、publish、rollback | 统一策略集与版本 |
| control.tenant、control.role、control.inclusion、control.grant | read、write | 租户、角色、继承、角色策略 |
| control.assignment、control.override、control.abac | read、write | 主体角色、主体覆盖、旧 ABAC |
| control.app、control.attribute、control.schema | read、write | 应用、托管属性、旧 Schema |
| control.audit | read | 审计查询 |

1. 先部署兼容模式。在 system 租户核对旧权限、通配符和显式拒绝。按最小权限为新版配置角色，尤其检查 write 所含的新增、修改和删除操作。只允许校验草稿的应用不应获得 publish 或 rollback。
2. 用同一应用验证 REST 与 gRPC 的允许、拒绝和跨租户场景。切换全部实例到 unified 后再删除旧策略。切换期避免混合流量，回退时恢复旧配置和原策略。
3. `server.environment: production` 要求开启应用鉴权并提供可用的密钥环。省略环境保留开发配置行为。终端用户身份始终由上游提供。

### 初始化第一个管理员

1. 在 PostgreSQL 应用迁移，确认 000002 已创建 system 租户和 platform_admin 角色。全程保持管理 API 关闭。配置 `storage.driver: postgres`、`auth.enabled: true` 和有效的 HMAC 密钥环。示例使用 `AUTHZLY_HMAC_ACTIVE_KEY_ID=k1`，对应环境变量 `AUTHZLY_HMAC_KEYS_K1` 的值为至少 32 字节随机密钥的 Base64 编码。
2. 在受信任的运维主机执行 `go run ./cmd/bootstrap-admin CONFIG NEW_KEY_FILE`。命令锁定 system 租户，检查已有应用，创建首个 M2M 应用并绑定平台管理员。它在提交前将应用密钥写入新建的 0600 文件，拒绝覆盖，不向标准输出打印。目标目录必须预先创建且仅管理员可访问。
3. 文件写入失败时事务回滚。如果提交状态不明，先检查数据库和目标文件，再决定是否重试。即使已有应用全部吊销也不会允许重新初始化。成功后把密钥转入受控凭证存储，启动服务并验证管理查询。此命令不提供在线提权或恢复入口。

### 验收

运行 `make lint`、`make test` 和 `make api-check`。契约检查同时覆盖 REST 路由、控制面 RPC 与权限映射。单独测试撤权、过期、失效通知、草稿只读性和批内一致性。性能数据仅表示本地进程开销。

本次在 Apple M4 Pro、darwin/arm64、单 CPU 下每组跑 10 次，以 benchstat 中位数记录。快照基准使用内存仓储、一项角色授权和已预热的引擎。草稿包含一条带 CEL 条件的策略。权限映射基准只测 HTTP 校验路径的资源与动作查找。结果不含网络、PostgreSQL 查询、Redis 或完整请求认证开销。

| 场景 | 时间 / 次 | 分配次数 |
| --- | ---: | ---: |
| strict 快照检查 | 1.555 µs | 21 |
| event_driven 快照检查 | 1.506 µs | 21 |
| ValidatePolicySet | 15.11 µs | 157 |
| legacy 权限映射 | 88.26 ns | 3 |
| unified 权限映射 | 18.46 ns | 0 |

```sh
go test -p 1 -run '^$' -bench '^Benchmark(SnapshotCheck|ValidatePolicySet|ControlPermission)$' \
  -benchmem -cpu=1 -benchtime=250ms -count=10 ./internal/repo/cache ./internal/svc ./internal/transport/controlperm
# TEST_PG_DSN 指向独立测试库。核对日志中 PostgreSQL 测试实际执行，避免把 SKIP 算成通过。
go test -race -tags=integration -count=1 -shuffle=on -v ./internal/repo/dao
```

<a id="m9"></a>
## 13. M9.1 管理控制台设计

[M9.1 技术设计与线框图](m9-console.html)包含组件图、权限矩阵线框图、发布时序、接口权限和 12 组验收用例。控制台复用 M9.0 的管理与决策 API。

### 部署与职责

保持现有单进程部署。控制台随 Go 程序嵌入，由 `InitHTTP` 注册同源静态资源。浏览器通过 REST 使用既有能力，管理写入由 `ControlService` 执行，检查由 `Service` 调用租户快照。嵌入式 Go 内核、SDK、CLI 和 gRPC 不依赖页面。首版不新增业务接口、持久化表或独立服务。

| 工作区 | 数据来源 | 可以得出的结论 |
| --- | --- | --- |
| 租户概览、主体与角色 | 当前连接、租户、绑定、继承与静态权限 | 当前工作范围与可见授权来源。权限不足时标明缺失来源 |
| 权限矩阵 | 统一策略集与旧角色规则分别读取 | 声明了哪些规则。通配、条件、实例限制和相反效果都可追溯到原文 |
| 策略与版本 | 策略集、只读校验、条件发布、历史与回滚 | 草稿变更了哪些声明，哪一版已提交 |
| 授权调试 | Check、BatchCheck、Simulate | 前两者给出实际决策，最后一项只给出表达式结果 |
| 决策审计 | 审计记录、历史策略集 | 已记录的请求与决策证据。缺失的历史角色、属性不能由当前值补齐 |

### 数据边界

- 同源 Web 控制台只持有当前页面的租户、可选的应用凭证和编辑草稿。认证仍由上游和已有 M2M 中间件完成。页面资源可以公开读取，不携带业务数据或预置凭证。API 继续经过租户校验、管理面鉴权与限流。
- 每次切换租户或凭证清除前一连接的数据和调试输入，丢弃过期响应。页面不将密钥放入 URL、Web Storage、日志或导出的策略。部署使用 HTTPS 与可信反向代理。关闭 M2M 的开发实例只能放在可信网络。
- 统一策略矩阵以资源类型为范围，行是主体选择器，列是注册动作。通配动作按目录扩展。停用策略不展示为授权。条件、有效期、特定资源实例及冲突需要展开核对。角色授权矩阵单独展示旧 RBAC 直接配置，便于核对传统系统的规则。静态矩阵不推导最终访问权限，真实角色继承、主体覆盖、环境属性和拒绝优先级由服务端 Check 决定。

### M9.0 已提供的管理能力

- `GET /api/v1/admin/roles/policies` 等价于 gRPC ListRolePolicies 省略 role_code。兼容模式沿用 control.roles 的 get 权限，统一模式使用 control.grant 的 read 权限，按租户查询，避免按角色逐个请求。现有单角色路径保持原状。
- `POST /api/v1/admin/policy-set/validate` 和 `ControlService.ValidatePolicySet` 复用现有发布文档与校验逻辑，检查租户、Schema、动作、选择器、CEL 及当前 revision。只读操作不写历史，不递增版本，不广播。验证通过不预留版本号。实际发布仍由 PUT 在事务内执行条件写入。legacy 模式下 REST 只读校验按 control.policy_set 的 put 权限授权，避免为编辑器额外授予回滚用的 post 权限。gRPC 按方法名鉴权。

### M9.1 页面行为

- 编辑器保留资源目录和所有策略字段。草稿与已发布集合分离。确认时显示租户、基准版本及增删改清单。409 保留草稿，不自动换版本重试。版本历史读取单版后才允许确认回滚。策略集之外的 RBAC、旧 ABAC 和托管属性不在回滚范围。
- 调试支持传统 ID 和类型化请求，检查与批量检查启用 Explain。批量一次最多 100 项。单表达式试算只表示 CEL 布尔值。三者只查询已发布环境。类型化响应必须确认 typed 标记。旧节点或缺少权限时显示错误，禁止把失败解读成允许。
- 页面显式指定租户。查询、请求体与批次项的租户必须一致。可打印 ASCII 租户同时发送 `X-Tenant-ID`。其他租户使用同一中间件支持的 `tenant_id` 查询参数，避免请求头编码不一致。一个页面批次只处理一个租户，切换后即使旧请求最后返回 401 也不得清除新连接。调用应用的身份不能作为被检查主体或人工操作人的证明。
- 基线保存读取时的完整策略集与租户版本。校验只对同一连接、租户、基线和草稿内容有效。提交超时或结果未知时，先重读策略和版本历史并核对请求标识，禁止自动重试。成功提交后以同租户 Check 的实际版本复核。版本缺失或为零时标为未知。
- 租户版本还会因角色等变更前进，历史策略集版本允许不连续。排查时可查看不晚于决策版本的最近一份策略集，历史不完整时注明无法确认。审计写入异步，查不到记录不能证明没有调用。

### 部署与验收

1. 先声明静态路由契约，再执行 `make openapi`。M9.1 仅注册 `/console/`、`/console/app.js`、`/console/model.js`、`/console/styles.css` 四个 GET 入口，页面不内嵌租户数据。
2. 升级时先部署支持草稿校验的 API。页面不回退到未校验发布。缺少策略读取权限时仍允许独立填写检查请求。停用页面不改变任何现有 API 的行为。
3. 用 [read-own 样例](../examples/policies/tests.json) 验证角色和所有权的组合，再覆盖跨租户迟到响应、并发冲突、超时、旧节点和批量边界。用 10 条和 1 万条策略分别测量整集传输、索引、首屏时间与内存，确保没有逐格网络调用。提交前执行页面测试、`make lint`、`make test` 和 `make api-check`。

### 复测方法与本机基准

服务端测试沿用 Go 工具链。前端纯函数测试与基准使用 Node.js 24 内置模块，无需安装 npm 依赖。

```sh
node --check web/assets/app.js
node --test web/model.test.mjs
node --expose-gc web/bench.mjs
GIN_MODE=release go test -run '^$' -bench BenchmarkConsoleAsset -cpu 1 -benchmem -benchtime=150ms -count=10 ./web
```

Apple M4 Pro 本机测量。Go 1.27.3 使用 Gin 与每次新建的 httptest 记录器，10 次中位数为入口 1.35 µs、app.js 5.30 µs，每次均为 17 次分配。包含将响应复制到内存记录器的成本，不含网络。

| 策略数 | JSON 字节数 | 解析和结构检查 | 索引及前 25 行 read 列合并 | 相同策略集比较 | Node 堆增量 | Chrome 刷新到出现首行 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 1,441 | 0.052 ms | 0.007 ms | 0.011 ms | 0.062 MiB | 15 ms |
| 10,000 | 1,429,516 | 36.03 ms | 2.03 ms | 8.22 ms | 40.95 MiB | 96 ms |

Node.js 24.11.1 预热 3 次后取 11 次中位数。每条策略对应一个角色，动作在 read 与通配之间交替。堆增量受垃圾回收影响，仅为采样差值。Chrome 使用相同的数据分布及模拟同源响应，预热一次后取 7 次中位数，包含解析、索引和首帧 DOM，最多显示 25 行。整集传输量和解析开销仍随策略数增长。

浏览器功能验证使用临时内存服务。覆盖发布、按单元格调试、批量顺序、试算、版本回滚、审计关联和并发冲突。额外模拟旧租户迟到的 401、读取被拒、过期校验结果和已提交但响应丢失。对照测试时应确认旧连接无法清除新凭证，过期校验无法启用发布，结果未知不会再次发送写请求。

<a id="m92"></a>
## 14. M9.2 PostgreSQL 与 Redis 多实例验收

### 部署约束与兼容性

| 项目 | 设置和行为 |
| --- | --- |
| 权威数据 | 全部节点的 `db.dsn` 指向同一 PostgreSQL 主库。发布、回滚继续用租户 revision 比较并写入，竞争同一版本时只有一次提交，冲突返回 409。只读副本延迟会破坏严格校验的前提。 |
| 连接预算 | `db.max_open_conns` 缺省或为 0 时每进程 16，负值启动失败。空闲连接上限取相同值，空闲 5 分钟后回收。滚动更新期间按新旧实例总数计算，还要预留迁移、运维和其他服务的连接。老配置升级后也生效。 |
| 频道隔离 | `redis.channel` 留空沿用 `authz:policy:changed`。相同主库的读写节点用同一频道。共享 Redis 时不同部署应使用不同频道，单独修改 Redis DB 编号不能隔离广播。限制频道写入权限，错误的高版本通知会使旧版本无法装入。 |
| 滚动升级 | 老节点只认识默认频道。先保留默认频道升级所有节点。要改频道，先切换严格校验，统一频道并确认订阅后再切回事件模式。该版本无新增迁移或业务协议变更。 |
| 撤权要求 | `system` 固定严格校验。业务请求要求提交后的新检查立即看见撤权时保持 `strict`。缓存窗口只适用于业务租户。批内仍固定首次观察到的快照，托管属性和策略没有跨请求事务保证。 |
| 时钟 | 进程内租约使用单调时钟。数据库时间与本机时间仍参与不同的有效期判断，部署节点需保持时钟同步。 |

### 故障与运行信号

- PostgreSQL 事务提交后先失效本机，再通过保留请求值的独立上下文尝试广播，上下文预算 1 秒。Redis 的拨号和读写分别配置 250 毫秒超时。通知出错时 `authz_policy_publish_errors_total` 增加。禁止仅因通知失败重放写入。
- 使用事件模式的服务每进程应有一个确认订阅，观察 `authz_policy_subscriptions`。严格模式或未配置 Redis 时 0 属于正常情况。检测到断线后按严格模式查库。重新订阅后，旧连接期间校验的快照必须重新核对。
- 已经丢失的通知由下一次到期检查发现。默认兜底间隔 1 秒，测试刻意设为 1.5 秒以区分广播和兜底。间隔从上次核验计算，不是后台主动刷新，也不包含调度、数据库和编译时间。订阅确认不能证明所有消息均已收到。
- PostgreSQL 停机时 `/healthz` 保持存活，`/readyz` 返回 5xx。生产模式调用还需要查库验证 M2M 凭证。拒绝将依赖错误转换为允许。恢复后先检查就绪，再从每个实例核对预期决策与版本。监控 `authz_policy_reload_total` 的 error、stale。
- 审计异步写库，与策略历史的事务保证不同。`authz_audit_dropped_total` 包括队列满、队列关闭以及落库未确认的批次条数。数据库突然中断时待写记录可能丢失，写入结果不明时该计数也可能高估丢失量。测试曾在队列未排空时停库，观察到该指标增加。计划维护应先摘流并核对落库，再停数据库。没有引入持久队列或自动重放。

### 一键复测

[测试进程管理](../scripts/cluster/process_test.go)使用临时目录、随机回环端口、临时数据库口令与应用密钥，真实执行迁移、管理员自举、三实例启动及故障恢复。测试只停止自己创建的子进程，不读取生产配置。运行用户须能以非 root 身份执行 `initdb`、`postgres` 和 `redis-server`。优先查找 PATH，也支持本机忽略目录 `bin/tools/cluster/postgres/bin` 与 `bin/tools/cluster/redis`。不需要 Docker。

```sh
make cluster-test
make cluster-test CLUSTER_TEST_FLAGS=-count=3
make cluster-test CLUSTER_BUILD_FLAGS=-race CLUSTER_TEST_FLAGS=-short
```

[跨实例验证](../scripts/cluster/cluster_test.go)与[压力场景](../scripts/cluster/load_test.go)使用真实 REST、生产模式 M2M、统一管理权限和异步审计。两个事件实例共享 Redis，一个严格实例故意不发广播。正常生产混部时写节点仍应配置 Redis。

1. 预热后发布拒绝，检查写节点、严格节点和远端事件节点。再从另一节点回滚。经无 Redis 的节点写入，观察兜底收敛。
2. 停 Redis，等待两个订阅归零，核验就绪状态、发布错误计数和逐请求撤权。重启 Redis，要求重新确认订阅并重新验证广播。
3. 在计划停库前，用三个进程的决策计数核对 PostgreSQL 审计行数。停库检查探针和受保护请求。恢复后要求三节点均读到停库前的版本与效果。
4. 每个读场景 24 个并发客户端各运行 1,000 次检查，短测为 100 次。逐项验证 HTTP 状态、类型标记、允许结果和版本。两个写节点竞争同一基线，要求一个成功、一个冲突。
5. 8 个读客户端各执行 100 批，每批 8 项，同时交替发布 12 次允许与拒绝。按版本奇偶核对效果，检查同批版本一致、同一客户端版本不回退，并要求读者实际观察到变更。
6. 给普通租户应用临时授予管理角色。跨租户请求必须拒绝。通过无通知节点撤销该角色后，已预热的事件节点必须立即拒绝管理请求。再撤销应用，数据面必须返回 401。再次核对审计总数和丢失指标。

已有 DAO 集成测试单独使用 `TEST_PG_DSN` 指定测试库，在独立 schema 中操作。显式指定但无法连接时测试失败，未指定且本地 Compose 不可用时保持原跳过规则。

### 本机验证记录

Apple M4 Pro，darwin/arm64，Go 1.27.3，PostgreSQL 18.4，Redis 8.2.3。三进程与依赖在同一台主机，单个业务租户、一条带 CEL 的统一策略。客户端复用 HTTP 连接，请求覆盖 M2M 查库、托管属性读取、决策及异步审计入队。下表是六轮各自吞吐和分位数的中位数。每轮各场景 24,000 次请求，未启用竞态检测。

| 场景 | 请求/秒中位数 | 六轮范围 | P50 | P95 | P99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 单实例 strict | 12,112 | 7,581–17,282 | 1.76 ms | 3.96 ms | 6.43 ms |
| 单实例 event_driven | 19,280 | 12,804–25,015 | 1.05 ms | 2.43 ms | 4.41 ms |
| 双实例 event_driven 合计 | 18,003 | 14,008–23,859 | 0.79 ms | 3.52 ms | 9.52 ms |

六轮累计 432,000 次定量单项请求和 4,800 个并发批次。含收敛探测在内，共核对 471,869 条决策审计记录，六轮各自与服务计数一致。正常广播后首个远端撤权复查中位数 2.53 ms，刻意漏发约 1.502 秒。两者从收到发布响应后开始观察。另用启用竞态检测的服务二进制通过短测。

连接池对照使用较短负载，每场景 2,400 次、各跑三轮。在相同的日志修复下，原连接池与每进程 16 连接的严格模式 P95 中位数分别为 24.94 ms 与 2.66 ms。结果只用于选择本机起点。依赖共享、系统负载及连接预热影响显著。双实例没有显示同机线性扩容收益。跨主机网络、长期浸泡、主从切换与特定业务流量仍需在目标环境验证。

<a id="m100"></a>
## 15. M10.0 统一授权输入与领域模型

本阶段落实[改造清单](comparison-and-roadmap.md)中的第一组任务。公开的 `core.Authorizer`、请求字段、REST 与 Protobuf 契约保持兼容，无需数据库迁移或调整服务配置。新接入使用[读者示例](../examples/policies/README.md)和[旧模型迁移步骤](../ARCHITECTURE.md#m100-统一授权输入与兼容边界)。

### 15.1 一套请求规则

- [core.Request](../core/request.go)集中管理主体、资源、动作和属性。`IsTyped` 表示调用方提供了任一类型，缺少另一种类型会被拒绝。`ValidateKinds` 保留旧有的类型和通配符检查，`Validate` 额外要求非空的主体、资源和动作。必填错误保留原消息，并支持 `errors.Is(err, core.ErrInvalidInput)`。
- [服务层](../internal/svc/service.go)先确认租户边界，再验证输入。批量请求整批校验通过后才读属性。传统试算可只提供属性，类型化试算缺少必填字段时提前返回输入错误。独立嵌入时内核也会执行相同校验。
- [策略模型](../core/policy/set.go)统一效果和组合模式的字符串值、实体组合键及角色键。沿用各层已有的 Go 命名类型，保留原有调用代码。单次决策只生成一次租户和实体查询键，CEL 与类型化选择器继续使用原始 ID。只有请求解释时才收集匹配细节。
- 远程 SDK 继续按传输协议返回服务端错误。在客户端检查类型配对，并验证旧节点是否确认类型化请求。未收到确认时返回 `ErrTypedUnsupported`。业务方固定请求模式，不增加会猜测字符串格式的 `Can` 方法。

| 业务意图 | 推荐入口 | 旧行为及边界 |
| --- | --- | --- |
| 一组用户获得某种资格 | 角色、继承及主体绑定 | 角色策略和主体覆盖继续生效。RBAC 内先看主体覆盖，再看角色，同层拒绝优先 |
| 少数主体有例外 | 明确指定主体的统一策略 | 旧主体允许可覆盖角色拒绝，不能越过旧 ABAC 拒绝，也不能单独满足类型化允许 |
| 按所有者等条件限制访问 | 资源 Schema、统一策略和 CEL | 旧 ABAC 仍在原范围求值，显式拒绝继续生效。严格组合模式还要求 RBAC 先允许，有范围内的旧 ABAC 时须通过其检查 |
| 做出最终决定 | Check 或 BatchCheck | 类型化请求必须命中统一允许且无命中拒绝。Simulate 只计算候选表达式 |
| 恢复历史规则 | 按当前版本重新发布历史策略集 | 角色关系、旧规则和托管属性保持现状，恢复后应重复检查允许与拒绝样例 |

### 15.2 对照验收

[跨入口测试](../sdk/go/read_own_test.go)读取实际的 `policy.json`。嵌入引擎由应用注入可信 owner，另一个独立引擎从内存仓储加载快照和属性。服务通过 Gin 路由、原生 gRPC 和 Go SDK 接收相同请求。

| 情形 | 嵌入引擎 | HTTP | gRPC 与 Go SDK |
| --- | --- | --- | --- |
| Alice 是读者且拥有文档 | 允许，命中 read-own | 200，允许 | 成功，允许 |
| 所有者换为 Bob | 默认拒绝 | 200，拒绝 | 成功，拒绝 |
| Bob 是所有者但没有角色 | 默认拒绝 | 200，拒绝 | 成功，拒绝 |
| 缺少必填托管字段 owner | ErrInvalidInput | 400 | InvalidArgument |

业务拒绝是成功返回的决策。输入错误需要修正请求或补齐属性。依赖或传输错误表示无法获得可靠决策，调用方停止受保护操作。实例依赖中断的验收沿用 [M9.2](#m92)。[服务边界测试](../internal/svc/boundary_test.go)验证跨租户检查先于属性读取，[兼容性测试](../sdk/go/compatibility_test.go)覆盖旧节点和不完整类型。

本轮 `make lint` 返回 0 issues，`make test` 的 33 个有测试的包和 `make api-check` 均通过。另运行 `make cluster-test` 短测与完整测试。完整测试使用同机 PostgreSQL、Redis 和三个服务进程，完成 800 个并发批次与 12 次交替发布，最终核对 78,647 条审计记录。该结果只覆盖本机测试环境。

### 15.3 Casbin 消融与性能

[角色图实验](../core/rbac/ablation_test.go)保留 Alice 的直接读允许和 staff 的读拒绝。存在 Alice → editor → staff 时读取被拒绝，移除角色关系后变为允许，同时丢失继承的编辑授权。此实验说明必须保留角色关系语义，无法据此断言只有 Casbin 能实现它。Casbin 目前还负责隐式角色、权限展开和解释路径查询，现阶段保留它。[索引等价测试](../core/rbac/index_test.go)逐项对照租户、继承深度、通配符和拒绝结果。

Apple M4 Pro，darwin/arm64，Go 1.27.3，单核，关闭 race。下表为修改前后两个测试二进制按旧、新、新、旧交替跑五组，每版十轮、每项 500 ms 的 benchstat 中位数。使用 10 条规则的热查询，未开启 Explain。

| 场景 | 修改前耗时 | 修改后耗时 | 每次分配字节 | 每次分配次数 |
| --- | ---: | ---: | ---: | ---: |
| 类型化检查含 CEL | 3.298 µs | 3.054 µs | 3504 → 3368 | 62 → 52 |
| RBAC 检查 | 1.499 µs | 1.429 µs | 1272 → 1168 | 21 → 15 |

交替运行时类型化检查耗时下降约 7.4%，RBAC 耗时差异未达到显著水平。另一次每版连续十轮、每项 250 ms 的测试中，两类耗时均未达到显著差异，分配次数与上表相同。以分配减少作为可重复的收益，不能外推生产吞吐。

独立微基准各跑十轮、每项 250 ms。请求校验中位数 116.2 ns，零堆分配。同一角色图上放置 999 条无关规则和 1 条继承的通配规则，索引路径中位数 367.9 ns，直接调用 Casbin 模型求值中位数 533.2 µs。两条路径都使用 Casbin，后者不经过 Authzly 的候选索引。该对照不含主体覆盖、数据库、网络或快照构建。

```sh
go test ./sdk/go -run '^TestReadOwnContract$' -count=1 -v
go test ./core/rbac -run 'TestRoleGraphAblation|TestIndexedVerdictMatchesCasbin' -count=1
go test ./core -run '^$' -bench '^BenchmarkIndexedCheck$/(Typed|RBAC)/10$' -cpu=1 -benchmem -benchtime=500ms -count=10
go test -p=1 ./core ./core/rbac -run '^$' -bench '^Benchmark(RequestValidation|RoleIndex)$' -cpu=1 -benchmem -benchtime=250ms -count=10
```

<a id="m101"></a>

## 16. M10.1 日常权限管理

[管理流程与取舍](m10-console.md)说明页面、角色影响范围和写入边界。[从空租户操作五次检查](../examples/policies/README.md#console)可直接手工复现。

### 16.1 复用现有授权与写入路径

- 同源静态资源增加 `/console/ui.js` 和 `/console/management.js`，原入口与哈希页签保留。六个静态文件不携带业务数据。管理和检查仍调用原有 REST API，决策引擎、Proto、数据库表和 Go SDK 的调用方式不变。
- 新增的 `GET /api/v1/authz/control-access?tenant_id=default` 返回当前连接的 `tenant_id`、`auth_enabled`、可选的 `key_id` 和 `operations` 布尔表。沿用应用鉴权、限流和实际租户校验。该请求不接受待查询主体、权限表达式或目标路由。返回值只决定控件可用性，不能替代管理中间件。
- [权限映射](../internal/transport/controlperm/permissions.go)在注册时按现有 HTTP 权限分组。[能力查询](../internal/svc/control_access.go)在一次 system 租户 BatchCheck 中核验有用的权限，再结合平台身份和可选组件返回结果。校验出错或返回条数不符时不返回可用权限。旧模式中同一资源的 POST 与 DELETE 可能分开授权，界面分别判断授予和撤销。实际读写始终再次鉴权。
- 静态文件与这项 HTTP 元数据查询使用 OpenAPI 的 `console` 标签。生成的规范包含路径，已有 Go 客户端和服务端接口未增加必需方法。旧节点缺少查询接口时只尝试已有的只读操作，业务检查可独立使用。混合部署需先让提供页面的节点具备全套静态文件，避免分发新版入口却请求到旧版脚本。
- 主体绑定和个人例外分别按原表唯一键更新期限。内存管理接口现在核对角色是否存在，拒绝对已删除角色的写入，并对重复继承返回冲突。底层独立加载接口保留无角色目录的用法。策略发布仍以租户版本为条件。单独的绑定、规则和托管属性写入没有整集发布的乐观锁，确认框反映最近一次读取，提交后需要以重读与实际检查为准。
- 托管属性按对象整体替换。单次修改不会推进策略版本。发布和回滚不会撤销绑定或还原属性。个人例外与角色直接规则遵循既有 RBAC 优先级。类型化放行仍要求统一策略明确允许。旧 ABAC 保持只读查看。

### 16.2 验证记录

在本机内存模式与临时 PostgreSQL、Redis、生产鉴权配置下分别跑通读者示例。前四次决策的版本均为 r4，依次允许 Alice、拒绝 Alice、拒绝 Bob、允许 Alice。撤销绑定后 r5 拒绝 Alice。共享策略原文与 r2 一致。浏览器检查了五次实际审计及矩阵到角色的跳转。

| 检查 | 本轮结果 |
| --- | --- |
| `make lint`、`make test`、`make api-check` | 0 issues，33 个有测试的 Go 包通过竞态与乱序测试，路由、Proto 与权限映射检查通过 |
| [Go 权限测试](../internal/bootstrap/ioc/control_access_test.go)及[失败用例](../internal/svc/control_access_test.go) | 传统与统一权限、租户不匹配、缺失组件、过期提示、错误与不完整批次均经过核对 |
| [内存授权测试](../internal/repo/grants_test.go) | 长期改临时、到期边界、允许和拒绝并存、继承环、删除级联及租户隔离 |
| `make console-test` | 14 项 JS 模型测试和[真实 Chrome 管理流程](../web/browser.mjs)通过。使用临时集群测试签发和撤销密钥、受限调用、跨节点规则、切换租户、回滚和审计。模拟已提交后丢响应、重复点击、缺少能力接口与列表故障，检查空集合、键盘取消和窄屏布局 |
| `make cluster-test` | 3 个进程，800 个混合批次、6,400 次批内决策与 12 次交替发布。该轮最终核对 78,644 条审计记录，计数会随并发时序变化 |

运行服务无需 Node.js。前端模型测试和基准只依赖 Node.js 内置模块。完整浏览器验收还需要本机 Chrome、playwright-core 和 M9.2 所需的 PostgreSQL、Redis 工具。`make console-test` 优先复用可解析的 playwright-core（含 `NODE_PATH`），缺少时用 npm 将固定版本安装到忽略提交的 `bin/tools/console`。测试自行创建并关闭本机集群，无需外部数据库或管理员密钥。

```sh
node --test web/*.test.mjs
node --expose-gc web/bench.mjs
make console-test
```

### 16.3 性能与消融

本机 Apple M4 Pro，darwin/arm64，Go 1.27.3，Node.js 24.11.1。移除注册时的权限分组后，为每项管理操作生成一个检查请求。两版均使用一次 BatchCheck、同一平台管理员和热内存快照，执行相同的权限测试。按未分组、分组、分组、未分组的顺序交替五组，每版十轮，每轮 500 ms。以下为 benchstat 中位数。

| 单次管理能力查询 | 按操作逐项求值 | 相同权限只求值一次 |
| --- | ---: | ---: |
| 耗时 | 68.27 µs | 46.38 µs |
| 分配字节 | 63.63 KiB | 43.13 KiB |
| 分配次数 | 687 | 449 |

分组使本次测试的中位耗时降低 32.06%，分配次数降低 34.64%。只复用单个请求内的结果，不跨调用缓存放行决定。该基准不含 HTTP 凭证校验和数据库往返。另测六个嵌入资源，使用 Gin 与 httptest，单核十轮，每轮 250 ms。入口中位数 1.314 µs，app.js 为 5.263 µs，management.js 为 4.469 µs，每次均分配 17 次。

```sh
GIN_MODE=release go test ./internal/bootstrap/ioc -run '^$' -bench '^BenchmarkControlAccess$' -cpu=1 -benchmem -benchtime=500ms -count=10
GIN_MODE=release go test ./web -run '^$' -bench '^BenchmarkConsoleAsset$' -cpu=1 -benchmem -benchtime=250ms -count=10
```

[前端基准](../web/bench.mjs)预热 3 轮，采样 11 轮。1 万条主体绑定和 9,999 条链式继承边的字段转换中位数为 3.147 ms，反向遍历与去重为 2.214 ms。1 万条策略的解析与结构检查为 33.331 ms，矩阵索引和首 25 行单列合并为 1.646 ms。结果不含网络与 DOM，不能外推大租户端到端延迟或生产吞吐。

<a id="m102"></a>

## 17. M10.2 权限来源、审计复查与变更影响

[设计与接口](m10-review.md)列出字段、权限矩阵、升级顺序及故障边界。[读者示例](../examples/policies/README.md#review)可在内存模式复现。M10.2 复用了两个参考项目中可独立验证的做法。借鉴 authz-master 的审计标识分列和命中策略追踪，借鉴 permission-platform-master 的角色关系反查与操作记录。继续沿用现有引擎、应用身份和租户边界。

### 17.1 依据与取舍

| 问题 | 证据来源与实现 | 保留的边界 |
| --- | --- | --- |
| 这次请求为何拒绝 | [来源采集](../core/explain.go)直接观察实际决策，沿现有角色图按需还原一条路径。HTTP、gRPC 和 Go SDK 保留原字段 | 解释关闭时不收集步骤。跳过无关主体或资源，超限时标记省略并保留决定结果的命中 |
| 当时发生了什么 | [决策](../internal/svc/service.go)写原始类型和 ID。[管理操作](../internal/svc/operation.go)按租户和请求记录应用、目标和结果。策略版本沿用发布事务 | 只有调用成功的检查进入决策流。管理流覆盖已进入服务并完成租户核对的写入。操作和决策均可能异步丢失 |
| 哪些人可能受影响 | [控制台投影](../web/assets/model.js)合并变更前后的直接主体、角色和通配范围，按需反向遍历继承图 | 在线绑定按当前可见的数据计算。查询失败、无权读取或存在通配符时不承诺穷举 |
| 行为变化符合预期吗 | [场景执行器](../internal/scenario/suite.go)在两个隔离引擎上固定同一求值时间，用一份显式绑定和模拟属性比较结果 | 场景覆盖由用户提供。没有第二套 CEL、常驻影子引擎、报告存储或审批服务。当前策略与候选可能相同且都不符合预期 |

评审读取基线并校验候选，执行前一次批量检查两项控制权限。请求中的版本与当前租户版本冲突时拒绝评审。报告只对应调用时读取的基线。浏览器在草稿、测试输入或连接变化时丢弃旧结果，发布时仍需在数据库内比较版本。策略回滚使用相同的场景组件，比对当前集和待重新发布的历史集。

### 17.2 兼容与验收

- 先执行 [000005](../migrations/20261220000005_audit_review.up.sql) 再运行新版。新增列的默认值支持旧写入。历史模式缺失时保持未知。[迁移测试](../internal/repo/dao/audit_review_integration_test.go)依次执行旧表写入、升级、混合读写、筛选、降级和再次旧表写入。
- 保留已有 Proto 字段号和策略发布、回滚请求。新的 [REST](../api/openapi/openapi.yaml) 与 [gRPC](../api/proto/authz/v1/control.proto) 方法分别是场景评审和操作审计查询。旧节点缺少新能力时，浏览器仍能检查并读取兼容结果。控制台入口与配套资源（包括新增的 `review.js`）按同一版本发布。自定义生成接口实现需适配新增方法。
- [跨协议测试](../sdk/go/read_own_test.go)比对嵌入式、REST、gRPC 与 Go SDK 的权限来源。[CLI 测试](../cmd/authzctl/main_test.go)保留无场景和无变化的原输出，同时检查候选与预期不符的情况。
- [故障测试](../scripts/cluster/audit_test.go)在临时 PostgreSQL 上持有审计表排他锁，确认插入等待后停库，预期丢失指标增加 1。重启后在一个节点发送同键的两种请求并制造版本冲突，立即退出该节点，在另一节点核对模式、来源、一次成功和一次冲突。正常维护先核对决策和操作两类写入再停库。未承诺进程崩溃时零丢失。
- [生命周期测试](../internal/svc/audit_review_test.go)分别覆盖队列满、写入失败、父上下文取消、并发关闭和排空。采集器对两个存储分别限时。服务进程必须给关闭流程留出足够时间，强制终止仍会丢失未确认记录。

### 17.3 性能与消融

Apple M4 Pro、darwin/arm64、Go 1.27.3、Node.js 24.11.1。以本轮工作开始时的 M10.1 工作区副本为基线。核心基准先分别编译测试程序，按旧、新、新、旧交替执行五组，每版各十轮，单核，每轮 250 ms。下表使用 benchstat 中位数。本机共享负载有波动，采用交错样本，未用不同时段的单独测量来判断加速。

| 内核单次检查 | M10.1 耗时 | M10.2 耗时 | M10.1 → M10.2 分配次数 | M10.2 字节/次 |
| --- | ---: | ---: | ---: | ---: |
| RBAC 索引，1 万条规则 | 1.408 µs | 1.404 µs | 15 → 15 | 1,168 |
| 传统 ABAC 索引，1 万条规则 | 2.634 µs | 2.641 µs | 45 → 45 | 3,176 |
| 类型化索引，1 万条规则 | 3.018 µs | 2.990 µs | 52 → 52 | 3,368 |
| 10 条传统 ABAC 条件，关闭解释 | 9.260 µs | 9.318 µs | 166 → 166 | 9,441 |
| 同一请求，开启解释 | 12.54 µs | 13.52 µs | 216 → 217 | 13,138 |

未开启解释的四项没有测得显著耗时差异，分配字节和次数相同。开启解释时增加了结构化步骤，耗时上升 7.79%，每次多分配 1,792 字节。曾用动态切片逐条追加，10 条条件开启解释时约 16,435 字节、221 次分配。保留原来的步骤上限，改用定长临时数组并只复制已记录部分后降至 13,138 字节、217 次分配。普通检查不会进入该函数。

以下为新增的 [继承路径](../core/explain_test.go)、[内存审计查询](../internal/svc/audit_review_test.go)和[隔离评审](../internal/svc/review_test.go)基准。单核十轮，每轮 300 ms。审计取最新 25 条，全部匹配、偏移量为 0，未含来源。评审从样例读取一份基线、编译两个隔离策略集并比较，100 项用例重用同一策略及角色绑定。

| 场景 | 中位耗时 | 每次分配 | 分配次数 |
| --- | ---: | ---: | ---: |
| 继承获得 editor，所有者不符，关闭解释 | 3.479 µs | 2.430 KiB | 41 |
| 同上，开启解释 | 5.577 µs | 3.743 KiB | 76 |
| 从 1 万条内存审计中查询一页 | 2.616 µs | 8 KiB | 1 |
| 评审 3 个场景 | 153.9 µs | 111.5 KiB | 1,500 |
| 评审 100 个场景 | 731.4 µs | 503.4 KiB | 7,516 |

[前端基准](../web/bench.mjs)预热三轮后取十一轮中位数。1 万条绑定、9,999 条链式继承边时，角色影响分析为 2.448 ms，变更策略候选扩展为 1.993 ms。1 万条绑定中四分之一即将到期，筛选和排序为 3.739 ms。计时不含网络、数据库查询、DOM 渲染或展开所有路径的开销。以上测量不能推算生产吞吐或查询深分页的耗时。

```sh
go test ./core -run '^$' -bench '^Benchmark(Explain|IndexedCheck)$' -benchmem -cpu=1 -benchtime=250ms -count=10
go test ./core -run '^$' -bench '^BenchmarkTypedSources$' -benchmem -cpu=1 -benchtime=300ms -count=10
go test ./internal/svc -run '^$' -bench '^Benchmark(PolicyReview|ReviewAuditPage)$' -benchmem -cpu=1 -benchtime=300ms -count=10
node --expose-gc web/bench.mjs
```

### 17.4 本轮验证结果

本轮在同一台机器上运行临时 PostgreSQL 18.4、Redis 8.2.3 和三个独立服务进程，其中两个通过事件更新快照，一个使用严格一致模式。结果用于回归检查，不能据此推算跨主机延迟或可用性。

| 命令 | 实测结果 |
| --- | --- |
| `make lint` | 0 issues |
| `make test` | 34 个有测试的 Go 包全部通过，启用 `-race -count=1 -shuffle=on` |
| `make api-check` | Proto 格式、Lint 和 OpenAPI 与实际路由比对通过。另用 `buf breaking` 对比本轮改动前的 Proto，未发现破坏性变更。临时目录内重新生成的页面组件和 OpenAPI 代码与工作区逐字节相同 |
| `make cluster-test` | 两轮各执行 72,000 次单次请求、800 批共 6,400 次决策，并发发布 12 次。计入准备和收敛探测后，分别核对 78,649 和 78,641 条决策，每轮另有业务租户 23 条操作、系统租户 2 条操作。探测次数随调度变化，各轮入库数均与当轮请求数一致 |
| `make console-test` | 18 项模型测试及真实 Chrome 流程通过。覆盖桌面与 360 像素宽视口、历史模式缺失、继承来源、撤权、回滚、报告过期和发布冲突。旧响应和延迟使用受控样例 |

[所有者检查](../examples/policies/README.md#review)提供一个可复现的反例。移除 `read-own` 的所有者条件后，三个场景中一个从拒绝变为允许，违反预期。已加载这组场景的控制台会阻止提交，报告保留变更与失败两项计数。没有提供场景时沿用原发布流程。

额外执行 `make cluster-test CLUSTER_BUILD_FLAGS=-race CLUSTER_TEST_FLAGS=-short`，服务进程的并发和停机测试通过。另在独立临时 PostgreSQL 上启用 `integration` 和 `-race`，11 项 DAO 集成测试通过。正常压力测试与故障注入分开统计，后者预期且只观察到一次中断写入。

<a id="m103"></a>

## 18. M10.3 审计可靠性与发布约束

[设计、升级步骤、双机演练和基准数据](m10-reliability.md)补充了第 17 节的兼容模式。审核页面的自选样例仍用于展示差异。强制场景随服务配置加载，校验、发布和回滚调用同一候选校验函数。

```mermaid
flowchart TD
  A[发布或回滚] --> B[解析租户与候选文档]
  B --> C[编译候选并运行已配置的强制场景]
  C -->|不符合预期| D[拒绝并记录失败尝试]
  C -->|通过| E[PostgreSQL 版本 CAS 与发布历史]
  E -->|冲突| D
  E --> F[同一事务保存成功操作]
  F -->|无法确认写入| G[回滚并返回错误]
  F -->|提交成功| H[失效本机快照并通知其他节点]
```

图中采用开启审计的 PostgreSQL。普通管理写入也复用事务提交入口。强制决策审计在返回前等待批量写入，不参与发布事务。两个独立 Linux 实例已验证断开 Redis、旧主停止、备库提升、服务重连和审计逐行一致。

<a id="m104"></a>
## 19. M10.4 大规模策略与多租户

- [候选索引](../core/typed.go)保留已排序的位置。单一非角色主体按类型与 ID 登记，主体通配只在该类型内匹配。M10.4 将角色及多个主体的规则放在共用列表，M10.5 的调整见[第 20 节](#m105)，避免主体、资源、动作的笛卡尔积。单项检查从两个完整候选集里选一个，之后仍检查所有选择器、时窗和条件。候选数估计允许重复，迭代时去重。
- [快照复制](../core/policy/set.go)对普通规则直接复制切片。资源目录、带时窗或非法 UTF-8 的规则保持 JSON 规范化，沿用原有错误行为。没有修改持久化格式、版本协议、强制回归或审计模式。
- [规模测试](m10-scale.md)覆盖每租户独立加载、多租户混合批次和同一资源的大量直接授权。M10.4 使用旧十层语义，M10.5 默认展开全部可达角色。多租户之间不共享可变索引或最终判定。

<a id="m105"></a>
## 20. M10.5 传递角色与容量预算

[迁移和测量记录](m10-capacity.md)补充第 19 节。默认启用完整可达性，`consistency.legacy_role_depth` 可在迁移期恢复十层语义。

1. [RBAC](../core/rbac/enforcer.go)先处理主体覆盖。需要角色时一次展开，保留内部原始键做精确匹配，再标准化并去重供 CEL 和统一策略使用。热范围按主体记住首个最高优先级的授权位置，同级仍按先后顺序选取来源。
2. [统一策略](../core/wildcard.go)用资源候选或主体和角色候选按原位置归并。超过游标容量时回到完整资源范围。只跳过能证明等价的连续无条件允许，保留第一条 ID 和实际命中数，后续拒绝和求值错误仍可终止决策。
3. [快照容量](../internal/repo/cache/capacity.go)复用原来的槽位锁。缓存按租户数和快照记录数回收，重建按实例排队。容量控制不改变数据库版本、失效通知、批次固定、审计确认和拒绝优先级。

## 21. M10.6 长时间运行、故障恢复和容量规划

[验收手册与证据](m10-endurance.md)区分服务稳定性、数据持久性和容量测算。部署拓扑、协议、授权、审计写入方式和数据库结构保持不变。

1. [窗口采样](../scripts/cluster/soak_test.go)只连接测试自己创建的数据库。在没有新流量的窗口间隙，核对每个读取租户的新增行数以及发布租户的全部收敛探针，再推进 ID 游标。序号允许有洞，未全部提交时不能推进游标。最后全表复核总数并通过管理 API 核对租户及发布操作。这个算法依赖测试独占写入和明确的停发边界，不能搬到有并发写入的线上库充当消费游标。
2. [容量报告](../scripts/capacity/main.go)仅读完整测试日志。热身、突发和持续阶段分别处理。决策行与 HTTP 请求分开计量。用实际行增量折算审计表及索引、WAL 生成量，使用单进程 RSS 采样最大值评估内存，用实例连接池上限核算滚动部署。减少读节点的对照实验验证同等压力下的服务余量。
3. [双机演练](../scripts/cluster/dr.py)只操作临时集群。旧主退出后才提升备库。提升前后对比已确认审计、策略状态和版本，验证错误期间的拒绝和恢复后的撤权。旧主保持隔离，原主机从新主重新做基础备份，恢复同步复制后重新验证。恢复服务与重新建立冗余分别计时。自动选主、仲裁及故障隔离由部署环境负责。

<a id="m107"></a>

## 22. M10.7 长尾延迟与生产验收

### 同租户属性读取

1. `Check`、`BatchCheck` 和 `Simulate` 继续先核对租户。批次先校验全部输入，按首次出现顺序访问租户，主体与资源在各自命名空间去重。每项保留独立的请求属性和返回位置。
2. [可选仓储接口](../internal/repo/attribute.go)按租户返回两张 ID 映射。PostgreSQL 查询限定租户，再对主体和资源分别匹配类型及 ID 集合。主体和资源共享这条语句的数据库快照。只绑定 [GORM Gen 的属性查询](../internal/repo/dao/query/attributes.go)，每次使用当前请求或事务的连接。只查一侧时直接复用按类型查询，避免单个 OR 分支改变租户过滤范围。
3. 未找到的属性按缺失处理。查询或解码失败时停止求值，不用旧接口重试。旧仓储继续支持按类型批读和逐键读。旧式单侧试算跳过空键。没有新增权限、凭据或属性缓存，策略快照和托管属性之间没有新增的原子性承诺。

### 观测和验收

- 原 `authz_check_duration_seconds` 仍标识求值耗时，批量仍按项折算。新增 `authz_slow_stage_total` 在单个阶段耗时达到 200 ms 时累加一次，使用固定枚举，包含失败。批量求值按整次调用统计，异步审计按实际刷写批次统计。连接池指标在拉取时读取 `sql.DB.Stats`，不发 SQL。
- [SLO 测试](../scripts/cluster/scale_test.go)为每档重新建库和预热，分别按 48 请求/秒与 P99 500 ms、650 请求/秒与 P99 250 ms 验收。时长须为整 30 秒的倍数。窗口 0 保留突发、资源和审计检查。持续阶段逐窗检查吞吐和延迟，任一窗超标则整档失败。计时不扣除慢响应，采样另记录最慢发送延误，客户端或主机暂停时吞吐门限仍生效。
- [存储检查](../scripts/cluster/soak_test.go)读取实际 PostgreSQL 数据目录和持久化设置，检查挂载设备。Docker 入口独立核实匿名卷和文件系统，SSH 入口要求不同私网地址和 Linux 启动 ID。二者共用同步复制、断开通知、停主、提升、对账和反向重建流程。只有实际核实过的物理拓扑才能提供跨物理机证据。

[复测命令、样本与局限](m10-slo.md)记录本轮结果。
