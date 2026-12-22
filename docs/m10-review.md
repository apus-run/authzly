# M10.2 权限来源、审计复查与变更评审

管理员需要回答三个问题。一次读取为何被拒，哪些主体可能受变更影响，候选策略是否让本应拒绝的读取通过。答案分别来自当次检查、当前绑定图和隔离场景。三者不能相互替代。

## 从一次拒绝开始

文档转让给 Bob 后，Alice 仍有 reader 角色，read-own 的条件不成立。撤销 Alice 的角色后再检查，即使把文档还给她，步骤也应停在角色匹配。两次最终原因都可能是 `default deny`。控制台应列出实际经过的步骤、命中策略和当次版本，并提供绑定、属性、策略的核对入口。

- 在 `core.Engine` 现有求值分支收集 `sources`。只在 `explain=true` 时生成，保留已有 `reason`、`trace`、`matched_policy_id` 和规则计数。直接授权、个人例外、继承路径、传统 ABAC 和统一策略分别标记。候选范围由原索引和选择器限定，错过角色、时间窗或条件不会被算作授权。
- 路径只用于定位，沿实际角色图反查，超出遍历预算时保留角色。保留前 16 个步骤，必要时附加 `omitted` 和一条决定结果的命中，最多 18 条。后续显式拒绝优先。路径搜索最多记录 256 个节点。解释不包含 CEL 源码、请求属性或托管值。最终结果始终取 Check。批量与单次共用求值逻辑。
- 角色页反查直接及继承绑定，区分在用、待生效和已过期。按到期窗口查询角色绑定与个人例外。列表展示范围、路径、时间和主体入口。静态候选不代表实际能访问，动态条件需要发起检查。

### 怎样读一次解释

在[五次检查](../examples/policies/README.md#console)的第二次，来源中会出现下面这一步。相应的 `effect` 描述规则本身。条件未通过，最终 `allowed` 仍为 false。

```json
{
  "layer": "policy",
  "kind": "role",
  "outcome": "condition_false",
  "effect": "allow",
  "policy_id": "read-own",
  "principal": "role:reader",
  "role_path": ["role:reader"]
}
```

| 当次步骤 | 下一步核对 |
| --- | --- |
| `rbac` 中的 `direct`、`role`、`override` | 查主体直授、直接或继承角色、个人例外以及实际匹配的资源和动作。类型化放行还须命中统一策略 |
| `policy` 中的 `missing_role` | 查角色绑定、继承与期限。多选一时展示一个相关候选，不能据此推断只有该角色可以满足 |
| `condition_false` | 在有权查看时打开对应策略和属性。审计记录不含当时的属性值 |
| `not_yet_valid`、`expired` | 核对规则生效时间与失效时间。起点包含，终点不包含 |
| `matched` | 区分命中的允许规则与最终结果。传统 ABAC 或统一策略显式拒绝可以覆盖之前的允许 |
| `no_match`、`omitted` 或无来源 | 前者表示该层未命中。截断或未开启解释时只能使用已有证据，不能推断未展示的规则均未执行 |

[解释采集](../core/explain.go)沿用 [RBAC](../core/rbac/enforcer.go)、[传统 ABAC](../core/abac/engine.go) 和[统一策略](../core/typed.go)的原有求值顺序。未开启解释时跳过来源收集和额外的角色路径搜索。请求无效或求值失败时调用方应按错误处理，不把调用错误列为正常拒绝。成功的单次与批量检查逐项入队。CEL 试算和场景比较不写业务决策审计。

## 三类记录的边界

| 证据 | 保存内容 | 能回答的问题 |
| --- | --- | --- |
| 决策审计 | 当次租户版本、请求标识、原始类型与 ID、动作、结论和可用的来源 | 当时检查了什么，为什么得到这个结果 |
| 管理操作 | 操作者、租户、请求标识、操作、目标、结果和可用的版本 | 哪次写入改变了授权关系，哪次在业务层失败 |
| 发布历史 | 与策略写入同一事务保存的策略集及发布信息 | 哪一份统一策略可以查看或重新发布 |

借鉴 `authz-master/backend/internal/entity/model/audit.go` 的类型和值分列，保留原有 `subject_id`、`resource` 组合键及查询方式。新记录显式写入 `request_mode`（legacy 或 typed）、`subject_kind`、`subject_raw_id`、`resource_kind`、`resource_raw_id`。传统 ID 整体保留。空模式代表信息不足，要求人工选择，不能按冒号自动推断。旧客户端仍能使用原字段。

复查只带入原始标识和动作，用户可补充请求属性。重新检查会读取当前角色、策略、托管属性和时间，并产生新的决策审计。两侧分别标明历史与当前结果。即便版本相同，属性也可能变化。版本号不连续并不代表漏发策略。回滚仍然只重新发布统一策略集。

借鉴 `permission-platform-master/internal/repository/dao/audit/{operation_log,user_role_log}.go` 的操作者、业务范围、请求与角色关联。控制服务在核对租户后记录管理写入，共用 HTTP 和 gRPC 入口的调用方上下文。无认证时不猜测操作者。不保存凭证、完整请求体、属性、策略文档或错误正文。协议解析、认证、租户拒绝等未进入对应写入的事件应查网关日志。操作单独存表，通过 `GET /api/v1/admin/audit-logs/operations` 或 `ListOperationLogs` 查询，避免旧节点把它当成授权决定。按租户隔离，支持时间、请求标识和目标等筛选。

### 查询与授权

| REST 路径，均在 `/api/v1/admin` 下 | gRPC 方法 | 统一权限 | 传统 HTTP 权限 |
| --- | --- | --- | --- |
| `GET /audit-logs` | `ListAuditLogs` | `control.audit` 的 `read` | `control.audit_logs` 的 `get` |
| `GET /audit-logs/operations` | `ListOperationLogs` | `control.audit` 的 `read` | `control.audit_logs` 的 `get` |
| `POST /policy-set/review` | `ReviewPolicySet` | `control.policy` 的 `read` 和 `validate` | `control.policy_set` 的 `get` 和 `put` |

传统 gRPC 按 `control.grpc` 与方法名授权，评审还需 `GetPolicySet`。控制面在同一个 `system` 租户快照上核对全部权限。缺项、拒绝、求值出错或版本不一致都不会放行。页面以 `control-access` 的操作表提示可用功能。发布和回滚仍有单独的写权限。旧 HTTP 审计读取权限也能读取管理操作，上线前应核对授权范围。

两个查询均接受 `tenant_id`、`request_id`、`from`、`to`、`limit`、`offset`。时间范围包含两端，HTTP 使用 RFC 3339。决策可再按 `subject_id`、`effect`、`request_mode` 精确筛选。操作可按 `actor`、`target`、`operation` 精确筛选，如 `target=user:alice` 和 `operation=RevokeSubjectRole`。以最新记录为起点翻页，持续写入时页间可能重叠。请求 ID 由调用方提供，一次批量可对应多行，不能用作全局唯一键。

管理操作结果为 `success`、`failure`、`conflict`。当前身份是已认证应用的 `app:<key_id>`，不能从共享凭证识别个人。凭证签发或撤销只记录公开标识。属性和应用等不推进策略版本的操作不填版本。失败操作没有新版本。按 `target` 命中同名对象后仍需核对具体操作、角色、资源和动作。

## 发布前比较

1. 从当前策略集建立草稿。展示基线租户、版本、资源和策略的增删改。对涉及角色的规则，展示可见的绑定候选，说明通配符、属性和时间条件的限制。
2. 可选提供与 `authzctl policy test` 相同的 [tests.json](../examples/policies/tests.json)。`POST /api/v1/admin/policy-set/review` 和 `ReviewPolicySet` 需要读取基线和评审候选的权限。校验租户和期望版本，冲突沿用 HTTP 409 和 gRPC `AlreadyExists`。单次服务端比较限制在 100 个场景和 500 个绑定内。
3. CLI 和服务共用场景执行器。在两个独立引擎上使用相同的场景绑定、请求和模拟托管属性。比较已发布的统一策略集与候选文档，不读取线上角色、例外、旧 ABAC 或托管属性，不写业务决策审计，不发布。场景属性仅用于本次试算。
4. 报告列出比较总数、前后效果及命中策略、预期不符和求值错误。移除 read-own 的所有者条件应标出 Alice 读 Bob 文档从拒绝变为允许。未提供场景、比较后无变化、结果过期及执行失败分别显示。仅命中策略改变也需要复核。
5. 修改草稿、场景、租户或发现版本变化后旧报告失效。迟到的响应不能覆盖新评审。提交仍执行原有版本比较交换。场景是评审辅助，现有无场景发布和回滚契约保留。

### 用同一份用例对照 CLI 与控制台

以下命令用于已发布原始 `read-own` 的[本机演示实例](../examples/policies/README.md)。需要 curl 和 jq。先读取当前基线，只在管道中删除所有者条件，不写入文件或在线集。

```sh
base=http://127.0.0.1:18087/api/v1/admin
curl --noproxy '*' -fsS "$base/policy-set?tenant_id=default" |
  jq --slurpfile suite examples/policies/tests.json '
    .data | {tenant_id:"default",revision,policy_set,scenarios:$suite[0]} |
    del(.policy_set.policies[] | select(.id=="read-own") | .condition)
  ' |
  curl --noproxy '*' -fsS "$base/policy-set/review" -H 'Content-Type: application/json' --data-binary @- |
  jq '.data | {revision,scenario_count,changed,failed,exceptions:[.results[] | select(.passed==false)]}'
```

预期 `scenario_count=3`、`changed=1`、`failed=1`。基线和候选都使用 `evaluated_at` 作为时间窗和 CEL 的 `env.time`。API 按输入顺序返回完整结果，控制台优先展示失败和变化。HTTP 请求体上限为 4 MiB，包括策略和场景。控制台将测试输入发送给所连服务，建议使用合成数据。CLI 的 `test` 和 `diff` 在本机执行，`diff` 仅读取远端基线。

| 比较结果 | 含义 |
| --- | --- |
| `changed` | 前后效果或命中策略 ID 不同。即使候选符合新预期，仍应审查变化 |
| `passed` | 候选效果符合 `allow`，并符合用例可选的 `matched_policy_id`。候选求值错误总是失败 |
| `error` | 资源未注册、属性不完整或求值出错。空白基线新建资源时也可能出现。它与正常拒绝分开统计 |

页面无自选场景时继续用原有校验和发布路径。[M10.3 强制回归](m10-reliability.md)在服务端独立执行，移除页面场景不会解除该约束。已选择场景后，文件读取异常、未完成、报告不一致、已经过期或存在失败都会禁用本次页面提交。可显式移除场景。该约束由控制台提供，不能当成强制审批。CLI 的 `diff` 保留原有 `scenario_changes` 结构，预期不符时另列 `scenario_failures`。需要自动阻断时使用 `policy test` 或随附测试的 `policy apply`。

[候选分析](../web/assets/model.js)取变更前后的启用规则，包含已删除的选择器和资源定义变更牵涉的策略。按需读取当前可见的绑定和继承，用一次反向广度优先搜索反查上级角色，只存下一跳，展示时再构造一条路径。缺少读取权限、主体通配和查询失败均提示覆盖边界。当前绑定与基线可能不在同一时刻，候选数量不能作为放行人数。

## 升级与可靠性

先执行增量迁移 `20261220000005`，再滚动部署服务端。新列带兼容默认值，旧写入不伪造模式。回退时先回退程序，保留扩展表列供排查。执行向下迁移会丢失新增信息，应先归档。

决策查询保留原接口，自定义旧仓储只需继续实现 `AuditStore`。支持管理操作记录时额外实现 `OperationStore`。检查结果的 `sources` 是增量字段，未开启或旧服务端缺失时沿用原因和 Trace。使用生成接口的自定义服务端和替身，重新生成后需补齐新增的管理方法。旧节点不提供新操作时控制台按能力表隐藏入口。

滚动升级时将 `/console/` 下的入口、页面片段和静态资源指向同一版本。旧节点没有 `/console/views/{page}` 或 `review.js` 时，若混用前端资源，页面将无法正常加载。[页面模板](../web/console.templ)只提供布局和标题，修改后执行 `make templ`。决策与操作记录仍通过有权限检查的管理接口读取。

M10.2 中两类记录共用有界异步队列与 `authz_audit_dropped_total`。采集器默认队列容量 4,096、批次 100、刷新周期 500 ms。每批分流写入两张表，各自有 5 秒超时。队列满或关闭时按条计数，存储失败按失败批次的条数计数。停机先停止接收，再按批次排空，多个停机调用都等到写入结束。进程崩溃可能丢失队列和在途批次，默认每进程最多容纳 4,096 条排队记录和 100 条处理中记录。持续故障期间损失可持续累积。写入结果未知时计数可能高估真实损失，进程骤停的未确认记录也可能来不及计数。适用于允许少量缺口的排障，不能承诺合规零丢失。[M10.3](m10-reliability.md)已把 PostgreSQL 成功管理写入与操作记录置于同一事务，支持决策写入同步确认。失败尝试仍沿用异步队列。

[验证记录](architecture-spec.md#m102)覆盖同键两种模式、历史空模式、角色继承与撤权、条件不符、显式拒绝、相同版本的属性变更、场景扩大访问、权限隔离、版本冲突、队列满、存储故障和排空。性能分开测量普通检查、解释、审计和隔离评审，浏览器与多实例验证使用真实 PostgreSQL 和 Redis。
