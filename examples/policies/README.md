# 第一次授权 · 谁能读文档 42

目标是让读者只能读取自己的文档。先用 [read-own](policy.json) 检查 Alice，再分别改变文档所有者和角色绑定，找出导致拒绝的原因。从仓库根目录启动服务。使用控制台只需要 Go 和浏览器。命令行方式另开一个终端，并准备 curl。

## 1. 启动本机体验环境

```sh
ENV_CONFIG=./examples/policies/demo.yaml go run ./cmd/server
```

请确认服务成功监听 `127.0.0.1:18087`。如果端口被占用，请停止操作，避免把示例写到已有服务。此配置关闭了应用鉴权，只供本机临时使用。退出服务会清空数据。重复体验时先重启，再从头执行。

<a id="console"></a>

## 使用控制台完成五次检查

打开 [示例控制台](http://127.0.0.1:18087/console/)，租户填写 `default`，应用密钥留空。以下步骤与后文的命令行操作任选一种，从新实例开始。

1. 在**资源与动作**中新增类型 `doc`，动作填写 `read`。资源属性填写 `{"owner":{"type":"string","required":true,"source":"managed"}}`。保存到草稿，点击**继续编辑策略**。
2. 新建策略 `read-own`，设为启用，效果为 `allow`。主体填写 `role:reader`，资源填写 `doc:*`，动作填写 `read`，CEL 条件填写 `subject.id == resource.owner`。校验草稿，核对一项资源和一项策略，再确认发布。历史版本为 r2。
3. 在**角色与继承**中创建编码为 `reader`、名称为“读者”的角色。在**主体授权**中输入类型 `user` 和 ID `alice`，查询后授予 `reader`，生效和到期时间留空。当前版本为 r4。
4. 在**托管属性**中选择资源，类型填写 `doc`，ID 填写 `42`。查询后创建属性 `{"owner":"alice"}`，核对后确认保存。
5. 在**授权调试**选择单次检查与类型化请求。主体类型为 `user`，资源类型为 `doc`，资源 ID 为 `42`，动作为 `read`。请求属性保留 `{}`，逐行执行下表。检查结果能跳回资源属性或主体授权。

| 次序 | 本次检查前的操作 | 主体 ID | 预期结果 |
| --- | --- | --- | --- |
| 1 | 保持初始配置 | alice | 允许，r4 |
| 2 | 将文档属性整体替换为 `{"owner":"bob"}` | alice | 拒绝，r4 |
| 3 | 仅切换主体 | bob | 拒绝，r4 |
| 4 | 将文档属性恢复为 `{"owner":"alice"}` | alice | 允许，r4 |
| 5 | 从检查结果打开主体授权，撤销 Alice 的 `reader` 绑定 | alice | 拒绝，r5 |

打开**决策审计**并清空主体筛选，核对五次结果。审计异步写入，必要时刷新。**权限矩阵**中的 `role:reader` 仍然有条件允许声明。最新发布的策略集仍是 r2。撤销绑定只推进租户版本，未改写共享策略。

<a id="review"></a>

### 复查拒绝并找出一次误授权

完成上表的五次检查后，在同一控制台继续操作。

1. 打开第 2 次的决策详情，核对 `read-own` 的“条件不成立”。第 5 次显示“缺少角色绑定”。打开第 1 次记录，选择**带入调试**并运行，预期看到历史允许 r4、当前拒绝 r5。进入**管理操作**，按对象 `user:alice` 查询授予和撤销记录。此演示关闭应用鉴权，操作者显示“未记录”。
2. 在**策略编辑**展开**场景回归**，选择仓库内的 [tests.json](tests.json)，点击**运行回归**。预期比较 3 项，无变化，全部通过。模拟绑定独立于线上刚撤销的角色。
3. 仅清空 `read-own` 的 CEL 条件，核对报告过期提示。再次运行，预期有 1 项变化且未通过。展开该行**查看场景输入**，确认 Alice 读取 `owner=bob` 的文档从拒绝变为允许。发布按钮保持禁用。
4. 点击**分析角色绑定**。即使本机此时已无 `reader` 绑定，测试仍能发现给未来读者扩大访问的风险。放弃本次草稿，保持已发布版本不变。

## 2. 检查策略并发布

在第二个终端按顺序执行余下命令。[三个离线场景](tests.json)分别验证允许、所有者不符、缺少角色。预期看到 `"valid":true` 和 `"passed":3`。

```sh
go run ./cmd/authzctl policy validate ./examples/policies
go run ./cmd/authzctl policy test ./examples/policies
```

发布会整体替换租户的统一策略集。新实例从版本 1 开始，先发布，再创建角色和绑定，版本依次到 2、3、4。离线场景中的绑定和托管属性只在测试进程生效，所以这里要显式写入它们。每次操作都应返回 `"code":200`。

```sh
authzly_demo() {
  curl --noproxy '*' -fsS -X "$1" "http://127.0.0.1:18087/api/v1/$2" \
    -H 'Content-Type: application/json' --data-binary "$3" && printf '\n'
}
authzly_demo PUT admin/policy-set @examples/policies/policy.json
authzly_demo POST admin/roles '{"tenant_id":"default","code":"reader","name":"读者"}'
binding='{"tenant_id":"default","subject_id":"user:alice","role_code":"reader"}'
authzly_demo POST admin/subject-roles "$binding"
authzly_demo PUT admin/attributes/resource/doc:42 '{"tenant_id":"default","attrs":{"owner":"alice"}}'
```

## 3. 转让文档，比较三次决策

管理接口用 `user:alice` 和 `doc:42` 定位实体。类型化 Check 将类型和 ID 分开传递。所有者由服务端读取，调用方无需传入。

```sh
check_document() {
  authzly_demo POST authz/check "{
    \"tenant_id\":\"default\",\"subject_kind\":\"user\",\"subject\":\"$1\",
    \"resource_kind\":\"doc\",\"resource\":\"42\",\"action\":\"read\",\"explain\":true
  }"
}
check_document alice
authzly_demo PUT admin/attributes/resource/doc:42 '{"tenant_id":"default","attrs":{"owner":"bob"}}'
check_document alice
check_document bob
```

| 主体 | 所有者 | data.allowed | data.trace 中的依据 |
| --- | --- | --- | --- |
| Alice | Alice | true | `roles=[reader]`，命中 `read-own` |
| Alice | Bob | false | 仍有角色，`condition=false` |
| Bob | Bob | false | `roles=[]`，没有匹配的允许规则 |

三次检查的 `data.revision` 都是 4。托管属性可以独立变更，单凭版本号无法还原当时的请求。

### 在 Go 应用中检查相同的请求

下面的函数展示远程 Go SDK 的调用方式。嵌入引擎使用相同的接口，需要额外提供托管属性。接入方从可信上下文取得 tenant 和 subjectID，业务路由固定资源类型与动作。

```go
func checkDocument(ctx context.Context, authz core.Authorizer, tenant, subjectID, docID string) (core.Decision, error) {
    req := core.NewRequest(tenant,
        core.Subject{Kind: "user", ID: subjectID},
        core.Resource{Kind: "doc", ID: docID},
        "read",
    )
    return authz.Check(ctx, req)
}
```

远程 SDK 由服务端读取 owner。直接使用嵌入引擎时，应用需要先加载策略、绑定角色，并在调用前用 `req = req.WithManagedAttributes(nil, map[string]any{"owner": ownerID})` 提供可信所有者。若读取所有者失败，立即返回错误。调用方仅在 `err == nil && decision.Allowed` 时继续。

[四种接入方式的可运行测试](../../sdk/go/read_own_test.go)包含完整配置。测试使用独立的内存服务和进程内 gRPC 连接，运行时无需切换本机演示配置。

```sh
go test ./sdk/go -run '^TestReadOwnContract$' -count=1 -v
```

## 4. 恢复所有者，再撤销角色

```sh
authzly_demo PUT admin/attributes/resource/doc:42 '{"tenant_id":"default","attrs":{"owner":"alice"}}'
check_document alice
authzly_demo DELETE admin/subject-roles "$binding"
check_document alice
```

Alice 先在版本 4 恢复访问，撤权后在版本 5 被拒绝。即使矩阵中仍有 `reader` 对 `doc` 的 `read` 声明，Alice 也已失去该角色。

打开[本机控制台](http://127.0.0.1:18087/console/)，选择租户 `default`，在「决策审计」查看五次检查。记录异步写入，稍后刷新即可。在「授权调试」手动选择类型化请求，填写 `user`、`alice`、`doc`、`42` 和 `read`，复查的是当前状态。回滚统一策略集也不会重新绑定角色或恢复所有者。

体验结束后在第一个终端按 Ctrl+C。继续阅读[产品设计与取舍](../../docs/product-architecture.md)或[服务部署](../../README.md#本地部署)。
