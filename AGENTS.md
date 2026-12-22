# Authzly 开发约定

默认用中文回复。修改前先检查工作区，保留用户已有改动。以下命令均在仓库根目录执行。

## 职责与分层

- Authzly 只负责授权。身份认证由上游处理，不在本仓库签发或解析令牌、管理 Cookie 或登录会话。
- 授权决策集中在 `core/`（`core/rbac`、`core/abac` 与 `core.Engine`）。保持租户隔离，未获明确允许或求值出错时拒绝访问。ABAC 显式拒绝优先于 RBAC 允许。
- `internal/svc/` 负责用例编排和业务校验。`internal/transport/rest/` 与 `internal/transport/grpc/` 负责协议转换，共用同一服务层，保持 `Check`、`BatchCheck`、`Simulate` 语义一致。
- `internal/domain/` 定义领域实体、值对象和共有错误。仓储接口与对应实现放在 `internal/repo/`，缓存通知接口与对应实现放在 `internal/repo/cache/`。
- PostgreSQL DAO 使用 GORM Gen。表结构由 `migrations/` 管理，查询模型和生成代码留在 `internal/repo/dao/`。通过当前请求或事务的数据库连接执行查询，保持租户隔离。
- 服务入口在 `cmd/server/`。`internal/bootstrap/ioc/` 的 `InitHTTP` 和 `InitGRPC` 直接注册路由和服务。新增授权操作沿用现有分层，详见[架构文档](ARCHITECTURE.md)。

## Go 实现

- 优先复用 [Gala](https://github.com/apus-run/gala) 的 `components/{conf,db,rdb,ginx,logger,eventbus}` 和 `pkg/{errcode,ctxkey,lang}`。已有 API 满足需求时直接调用。
- 专用逻辑放在使用它的业务包。出现明确的跨包复用需求后，再将通用工具提取到 `pkg/`，服务端基础设施放到 `internal/infra/`。
- 从协议层向服务和引擎传递请求的 `context.Context`，作为首个参数。服务和引擎保持独立于 Gin 和 gRPC。

## 契约与代码生成

先修改源文件，再按下表重新生成。禁止手改生成产物。

| 变更来源 | 生成命令 | 生成产物 |
| --- | --- | --- |
| `cmd/server/wire.go` 或相关 ProviderSet | `make wire` | `cmd/server/wire_gen.go` |
| `internal/repo/dao/model/` 或 `cmd/gen/dao/` 中的 GORM Gen 查询定义 | `make dao` | `internal/repo/dao/query/` |
| 带有 mockgen 指令的接口 | `make mocks` | `*.mock.go` |
| `api/proto/authz/v1/authz.proto` 或 `api/buf.gen.yaml` | `make buf` | `api/gen/proto/` |
| `api/openapi/openapi.yaml` 或 `cmd/gen/oapi/` 下的生成配置 | `make openapi` | `api/gen/openapi/` |
| `web/*.templ` | `make templ` | `web/*_templ.go` |

`make mocks` 会执行 `go generate ./...`，也可能更新 Wire、OpenAPI 和 templ 产物。只需更新 bootstrap 的 mock 时，运行 `go generate ./internal/bootstrap`。

## 静态检查与格式化

- golangci-lint 采用 v2 配置，统一维护 [scripts/lint/.golangci.yaml](scripts/lint/.golangci.yaml)。使用 `linters.settings`、`linters.exclusions` 和 `formatters` 等 v2 配置项。
- 通过 `make lint` 使用项目固定的 golangci-lint 版本。当前 `Makefile` 的 `LINT_VERSION` 为 `v2.16.0`，适配 Go 1.27。首次运行将官方二进制安装到 `bin/tools/`，后续复用。升级 Go 或 lint 工具时同步检查版本兼容性。
- 保持错误处理、上下文传递、安全、复杂度等检查有效。格式检查使用 gofumpt 和 goimports。生成代码按生成标记排除，测试文件按现有配置排除重复常量等检查。
- 优先修复告警。确需保留特殊行为时，使用针对具体检查项的 `//nolint:<linter>` 注释并说明原因。调整配置时应验证配置有效性及全仓检查结果。

## 验证

- 单元测试优先采用表驱动风格。修改授权逻辑时，覆盖租户隔离、默认拒绝、策略冲突和求值错误等相关场景。
- 修改 HTTP 路由或 API 契约后，运行 `make api-check`，检查 Proto 格式、Lint 以及 OpenAPI 与 Gin 注册路由的一致性。
- 修改 Go 代码或 lint 配置后运行 `make lint`，全仓检查应返回 `0 issues.`。提交前运行 `make lint` 和 `make test`（`-race -count=1 -shuffle=on`）。如有检查失败或未运行，在交付时说明原因。
