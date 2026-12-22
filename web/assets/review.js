import {
  auditInput,
  candidateBindings,
  jsonObject,
  policyImpact,
  records,
  revision,
  rolePath,
  verifyReport,
  windowState,
} from "./model.js"
import {
  area,
  button,
  code,
  el,
  field,
  input,
  note,
  rev,
  row,
  run,
  select,
  show,
  table,
  time,
  title,
} from "./ui.js"

const explanationNames = {
  "default deny": "默认拒绝，未命中有效的允许规则",
  "policy allow": "统一策略允许",
  "policy explicit deny": "统一策略显式拒绝",
  "rbac explicit deny": "角色规则或个人例外显式拒绝",
  "rbac deny": "严格模式要求先获得 RBAC 允许",
  "abac not matched": "严格模式下未命中有效的 ABAC 规则",
  "abac explicit deny": "传统 ABAC 显式拒绝",
  "abac allow": "传统 ABAC 允许",
  "rbac allow": "RBAC 允许",
}

const modeName = (d) =>
  d.request_mode === "typed" ? "类型化" : d.request_mode === "legacy" ? "传统 ID" : "模式未知"
const decision = (d) => (d.allowed ? "允许" : "拒绝") + " · " + rev(d.revision)
const stepNames = {
  no_match: "未命中角色规则或个人例外",
  missing_role: "缺少角色绑定",
  condition_false: "条件不成立",
  not_yet_valid: "尚未生效",
  expired: "已到期",
  error: "求值失败",
  omitted: "部分步骤已省略",
}

export function evidence(d, navigate) {
  const list = el("ol", "evidence")
  const box = el(
    "div",
    "stack",
    el(
      "b",
      "",
      (explanationNames[d.reason] ?? d.reason) + (d.matched_policy_id ? " · " + d.matched_policy_id : ""),
    ),
  )
  if (!d.sources?.length) return el("div", "stack", box, note("本次未记录详细来源。"))
  for (const s of d.sources) {
    if (s.outcome === "no_match" && d.sources.length > 1) continue
    const layer = { rbac: "RBAC", policy: "统一策略", abac: "传统 ABAC" }[s.layer]
    const kind = {
      direct: "直接授权",
      override: "个人例外",
      role: s.role_path?.length > 1 ? "角色继承" : "角色",
    }[s.kind]
    const match = s.outcome === "matched"
    const label = match
      ? s.effect === "deny"
        ? "显式拒绝"
        : "命中允许规则"
      : (stepNames[s.outcome] ?? s.outcome)
    const source = [layer, s.policy_id, kind].filter(Boolean).join(" · ")
    const path = s.role_path?.length ? s.role_path.join(" → ") : s.principal
    const detail = [path, s.resource, s.action].filter(Boolean).join(" / ")
    const links = []
    if (s.layer === "policy" && s.policy_id && navigate?.can("GetPolicySet"))
      links.push(button("查看当前策略", () => navigate.openPage("policies", s.policy_id), "link"))
    if (
      s.kind === "role" &&
      s.principal?.startsWith("role:") &&
      s.principal !== "role:*" &&
      navigate?.can("ListSubjectRoles")
    )
      links.push(button("查看角色绑定", () => navigate.openPage("roles", s.principal.slice(5)), "link"))
    list.append(
      el(
        "li",
        "",
        el(
          "div",
          "cell",
          el("b", match ? s.effect : "", [source, label].filter(Boolean).join(" · ")),
          detail ? el("small", "", detail) : null,
          links.length ? row(...links) : null,
        ),
      ),
    )
  }
  box.append(list)
  return box
}

export function historical(d) {
  return el(
    "div",
    "history-result",
    el("b", "", "历史决策 · " + decision(d)),
    note(
      time(d.created_at) + " · " + modeName(d) + " · " + d.subject_id + " / " + d.resource + " / " + d.action,
    ),
    el("details", "", el("summary", "", "当时的权限来源"), evidence(d)),
  )
}

const operations = {
  CreateRole: "创建角色",
  DeleteRole: "删除角色",
  AddRoleInclusion: "添加继承",
  RemoveRoleInclusion: "移除继承",
  AddRolePolicy: "添加角色规则",
  RemoveRolePolicy: "撤销角色规则",
  AssignSubjectRole: "授予或调整角色",
  RevokeSubjectRole: "撤销角色",
  SetSubjectOverride: "设置个人例外",
  RemoveSubjectOverride: "撤销个人例外",
  UpsertAttributes: "写入托管属性",
  DeleteAttributes: "清除托管属性",
  UpsertABACSchema: "更新属性约束",
  ReplacePolicySet: "发布策略",
  RollbackPolicySet: "回滚策略",
  CreateApp: "创建凭证",
  RevokeApp: "撤销凭证",
  CreateTenant: "创建租户",
  UpdateTenant: "修改租户",
  CreateABACPolicy: "创建传统 ABAC",
  UpdateABACPolicy: "更新传统 ABAC",
  DeleteABACPolicy: "删除传统 ABAC",
}

export function auditPage({ tenant, view, admin, can, openPage, cancel, inspect }, seed = {}) {
  const writes = !!seed.operations
  const queryID = input(seed.request_id)
  const subject = input(seed.subject, "主体 ID 或 kind:id"),
    effect = select(["全部", "allow", "deny"]),
    mode = select(["所有模式", "传统 ID", "类型化"])
  const actor = input(seed.actor, "app:…"),
    target = input(seed.target, "主体键、角色或资源 ID"),
    op = select(["全部操作", ...Object.keys(operations)])
  for (const option of op.options) if (operations[option.value]) option.textContent = operations[option.value]
  const from = input("", "", "datetime-local"),
    to = input("", "", "datetime-local")
  if (seed.from) {
    const d = new Date(seed.from)
    from.step = "any"
    from.value = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, -1)
  }
  const result = el("div", "stack")
  const tools = el(
    "div",
    "stack",
    row(
      ...(writes
        ? [field("操作者", actor), field("变更对象", target), field("操作类型", op)]
        : [field("主体", subject), field("效果", effect), field("请求模式", mode)]),
    ),
    row(
      field("请求 ID", queryID),
      field("开始", from),
      field("结束", to),
      button("查询", () => query(0), "primary"),
    ),
  )
  const tabs = row(
    button("决策记录", () => openPage("audit"), writes ? "" : "primary"),
    can("ListOperationLogs")
      ? button("管理操作", () => openPage("audit", { operations: true }), writes ? "primary" : "")
      : null,
    can("ListPolicyVersions") ? button("发布历史", () => openPage("history")) : null,
  )
  view.append(
    tabs,
    note(
      writes
        ? "管理操作按目标租户查询。异步记录可能有缺口，确认策略发布请核对版本历史。"
        : "记录异步写入，可能存在缺口。复查使用当前环境，同一版本的托管属性也可能变化。",
    ),
  )
  if (seed.version)
    view.append(note("已带入 " + rev(seed.version) + " 的发布时间，结果包含此后各版本，请核对决策版本。"))
  view.append(tools, result)
  tools.oninput = () => {
    cancel()
    result.replaceChildren(note("条件已变更，请查询。"))
  }
  function detail(d) {
    const review = (choice) => openPage("debug", auditInput(d, tenant, choice))
    const sk = input("", "例如 user"),
      rk = input("", "例如 doc")
    const retry = d.request_mode
      ? button("带入调试", () => review(), "primary")
      : el(
          "div",
          "stack",
          el("p", "warning", "旧记录未保存模式。请选择传统 ID，或填写两个原始类型以核对组合键。"),
          button("按传统 ID 复查", () => review({ mode: "legacy" })),
          row(
            field("原始主体类型", sk),
            field("原始资源类型", rk),
            button("按类型化复查", () =>
              review({ mode: "typed", subject_kind: sk.value, resource_kind: rk.value }),
            ),
          ),
        )
    show(
      title("决策详情 · " + decision(d)),
      note(
        time(d.created_at) +
          " · " +
          modeName(d) +
          " · " +
          d.subject_id +
          " / " +
          d.resource +
          " / " +
          d.action,
      ),
      evidence(d),
      retry,
      row(
        button("查看主体授权", () => openPage("subjects", { subject: d.subject_id })),
        can("ListOperationLogs")
          ? button("主体变更", () => openPage("audit", { operations: true, target: d.subject_id }))
          : null,
        can("ListOperationLogs")
          ? button("资源变更", () => openPage("audit", { operations: true, target: d.resource }))
          : null,
        d.revision && can("ListPolicyVersions") && can("GetPolicyVersion") && can("GetPolicySet")
          ? button("查找当时策略", async () => {
              const { versions } = await admin("ListPolicyVersions", "policy-set/versions", {
                before: revision(d.revision + 1),
                limit: 1,
              })
              if (!versions?.length) throw Error("没有可关联的历史策略集")
              await inspect(versions[0].revision)
            })
          : null,
      ),
      el("details", "", el("summary", "", "审计原文"), code(d)),
    )
  }
  function operationCells(d) {
    const label = Object.hasOwn(operations, d.operation) ? operations[d.operation] : d.operation
    const object = [d.target, d.role_code, d.resource, d.action, d.effect].filter(Boolean).join(" / ")
    const status = { success: "成功", failure: "失败", conflict: "冲突" }[d.result] ?? d.result
    return [
      time(d.created_at),
      d.actor || "未记录",
      label,
      object,
      el("b", d.result === "success" ? "allow" : "deny", status),
      d.revision ? rev(d.revision) : "—",
      button("详情", () =>
        show(
          title(label + " · " + status),
          note(d.tenant_id + " · " + object),
          code(d),
          d.revision &&
            ["ReplacePolicySet", "RollbackPolicySet"].includes(d.operation) &&
            can("GetPolicyVersion") &&
            can("GetPolicySet")
            ? button("查看发布版本", () => inspect(d.revision))
            : null,
          d.target &&
            [
              "RevokeSubjectRole",
              "AssignSubjectRole",
              "RemoveSubjectOverride",
              "SetSubjectOverride",
            ].includes(d.operation)
            ? button("查看主体授权", () => openPage("subjects", { subject: d.target }))
            : null,
        ),
      ),
    ]
  }
  async function query(offset) {
    cancel()
    result.replaceChildren()
    if (
      !from.validity.valid ||
      !to.validity.valid ||
      (from.value && to.value && from.valueAsNumber > to.valueAsNumber)
    )
      throw Error("请核对时间范围")
    const params = { limit: 26, offset, request_id: queryID.value }
    if (writes) {
      params.actor = actor.value
      params.target = target.value
      if (op.selectedIndex) params.operation = op.value
    } else {
      params.subject_id = subject.value
      if (effect.selectedIndex) params.effect = effect.value
      if (mode.selectedIndex) params.request_mode = mode.selectedIndex === 1 ? "legacy" : "typed"
    }
    if (from.value) params.from = new Date(from.value).toISOString()
    if (to.value) params.to = new Date(to.value).toISOString()
    const { logs } = writes
      ? await admin("ListOperationLogs", "audit-logs/operations", params)
      : await admin("ListAuditLogs", "audit-logs", params)
    if (!Array.isArray(logs) || logs.some((d) => d.tenant_id !== tenant))
      throw Error("审计响应不兼容或租户不一致")
    const heading = writes
      ? ["时间", "操作者", "操作", "变更对象", "结果", "版本", "查看"]
      : ["时间", "模式", "主体", "资源", "动作", "决策", "版本", "操作"]
    result.append(
      table(
        heading,
        logs.slice(0, 25),
        writes
          ? operationCells
          : (d) => [
              time(d.created_at),
              modeName(d),
              d.subject_id,
              d.resource,
              d.action,
              el("b", d.effect, d.allowed ? "允许" : "拒绝"),
              rev(d.revision),
              button("详情", () => detail(d)),
            ],
        "当前查询没有记录",
      ),
      row(
        offset ? button("上一页", () => query(offset - 25)) : null,
        logs.length > 25 ? button("下一页", () => query(offset + 25)) : null,
      ),
    )
  }
  return query(0)
}

// Expand only on request. Missing read access must never appear as zero impact.
export function impactPanel(base, next, entries, { tenant, admin, can }) {
  const impact = policyImpact(base, next, entries)
  const scope = el("div", "scope stack", el("b", "", "可能受影响的主体"))
  const parts = []
  if (impact.roles.size) parts.push("角色 " + [...impact.roles].join("、"))
  if (impact.subjects.size) parts.push("直接指定 " + impact.subjects.size + " 个主体")
  if (impact.wildcards.size) parts.push("通配 " + [...impact.wildcards].map((k) => k + ":*").join("、"))
  scope.append(note(parts.join(" · ") || "没有找到关联的启用策略。"))
  if (impact.subjects.size)
    scope.append(
      el("details", "", el("summary", "", "查看直接指定的主体"), note([...impact.subjects].join("、"))),
    )
  if ([...impact.wildcards].some((k) => k !== "role"))
    scope.append(el("p", "warning", "主体通配符可能覆盖未绑定角色的主体，无法枚举全部人选。"))
  if (!impact.roles.size && !impact.wildcards.has("role")) return scope
  if (!can("ListSubjectRoles")) {
    scope.append(note("无权查看主体绑定，关联范围未知。"))
    return scope
  }
  const host = el("div", "stack")
  const expand = button("分析角色绑定", async () => {
    expand.disabled = true
    host.replaceChildren(note("正在读取当前绑定…"))
    try {
      const [bindings, links] = await Promise.all([
        admin("ListSubjectRoles", "subject-roles"),
        can("ListRoleInclusions") ? admin("ListRoleInclusions", "role-inclusions") : undefined,
      ])
      const result = candidateBindings(
        impact,
        links && records(links, "inclusions", tenant),
        records(bindings, "bindings", tenant),
      )
      host.replaceChildren(
        note(
          "已知候选 " +
            result.subjects.size +
            " 个主体，含直接指定和当前关联绑定。绑定可能晚于基线，请核对生效时间与条件。",
        ),
        table(
          ["主体键", "角色路径", "状态"],
          result.rows,
          (b) => [b.subject_id, rolePath(result.paths, b.role_code).join(" → "), windowState(b)],
          "没有匹配的可见绑定",
          10,
        ),
      )
      if (!links) host.prepend(el("p", "warning", "无权读取继承关系，仅列出直接匹配的绑定。"))
    } catch (e) {
      if (e.name !== "AbortError") host.replaceChildren(el("p", "error", "绑定范围未知 · " + e.message))
    } finally {
      expand.disabled = false
    }
  })
  scope.append(row(expand), host)
  return scope
}

function reportView(report, suite, target) {
  const outcome = (o) =>
    el(
      "span",
      "cell",
      el(
        "b",
        o.effect === "allow" ? "allow" : "deny",
        { deny: "拒绝", allow: "允许", error: "求值错误" }[o.effect],
      ),
      o.matched_policy_id ? el("small", "", o.matched_policy_id) : null,
    )
  const counts =
    "已比较 " +
    report.scenario_count +
    " 项 · " +
    (report.changed ? report.changed + " 项变化" : "无变化") +
    " · " +
    report.failed +
    " 项不符合预期"
  const rows = report.results.map((r, i) => ({ ...r, test: suite.cases[i] }))
  const priority = (r) => (!r.passed ? 0 : r.changed ? 1 : 2)
  rows.sort((a, b) => priority(a) - priority(b))
  return el(
    "div",
    "stack",
    el("b", report.failed ? "deny" : "", counts),
    note(
      report.tenant_id +
        " · 基线 " +
        rev(report.revision) +
        " → " +
        target +
        " · " +
        time(report.evaluated_at),
    ),
    table(
      ["场景与预期", "基线", target, "核对"],
      rows,
      (r) => {
        const c = r.test
        const request =
          c.subject.kind +
          ":" +
          c.subject.id +
          " / " +
          c.resource.kind +
          ":" +
          c.resource.id +
          " / " +
          c.action
        return [
          el(
            "div",
            "cell",
            r.name,
            el("small", "", request),
            el(
              "small",
              "",
              "预期" + (c.allow ? "允许" : "拒绝") + (c.matched_policy_id ? " · " + c.matched_policy_id : ""),
            ),
            el("details", "", el("summary", "", "查看场景输入"), code(c)),
          ),
          outcome(r.before),
          outcome(r.after),
          el(
            "b",
            r.passed ? "" : "deny",
            r.passed ? (r.changed ? "有变化" : "通过") : r.changed ? "变化且未通过" : "未通过",
          ),
        ]
      },
      "",
      10,
    ),
  )
}

// The editor and rollback dialog own their own candidate and version. This
// component retains only local fixture input and the most recent complete run.
export function regressionPanel({ tenant, base, api, can, invalidate, validate, target = "候选草稿" }) {
  const text = area("", 7)
  text.placeholder = '{"bindings":[],"cases":[…]}'
  const file = input("", "", "file")
  file.accept = ".json,application/json"
  const result = el("div", "stack")
  result.setAttribute("aria-live", "polite")
  const runButton = button("运行回归", validate)
  const available = can("ReviewPolicySet")
  const hasSuite = () => loading || Boolean(loadError || text.value.trim())
  let generation = 0,
    hadReport = false,
    loading = false,
    loadError = ""
  function reset() {
    generation++
    runButton.disabled = loading || Boolean(loadError) || !hasSuite()
    if (loadError) {
      result.replaceChildren(el("p", "error", loadError))
      return
    }
    const message = loading
      ? "正在读取文件…"
      : !hasSuite()
        ? "未提供场景，尚未验证行为变化。"
        : hadReport
          ? "报告已过期，请重新运行回归。"
          : "已载入场景，等待运行。"
    result.replaceChildren(note(available ? message : "当前权限或节点不支持场景回归。"))
  }
  function clear() {
    text.value = file.value = ""
    hadReport = false
    loadError = ""
    loading = false
    invalidate()
  }
  text.oninput = () => {
    loadError = file.value = ""
    loading = false
    invalidate()
  }
  file.onchange = () =>
    run(async () => {
      const source = file.files[0]
      if (!source) return clear()
      loadError = ""
      loading = true
      invalidate()
      try {
        if (source.size > 4 * 1024 * 1024) throw Error("场景文件超过 4 MiB")
        const value = await source.text()
        if (source !== file.files[0] || !file.isConnected) return
        if (!value.trim()) throw Error("场景文件为空")
        text.value = value
      } catch (e) {
        if (source !== file.files[0] || !file.isConnected) return
        text.value = ""
        loadError = e.message + "，请重新选择或移除场景。"
      } finally {
        if (source === file.files[0] && file.isConnected) {
          loading = false
          invalidate()
        }
      }
    })
  const controls = el(
    "details",
    "",
    el("summary", "", "场景回归"),
    el(
      "div",
      "stack",
      note("沿用 CLI 的 tests.json。两侧共用场景内的绑定和模拟属性，不读取线上授权或属性。每次最多 100 项。若服务端已配置强制场景，发布和回滚时会独立校验，移除页面场景不会跳过校验。"),
      field("选择 tests.json", file),
      field("测试场景 JSON", text),
      row(runButton, button("移除场景", clear)),
    ),
  )
  controls.hidden = !available
  reset()
  async function evaluate(value) {
    if (loading) throw Error("请等待场景文件读取完成")
    if (loadError) throw Error(loadError)
    const body = { tenant_id: tenant, revision: base.revision, policy_set: value }
    if (!hasSuite()) return api("admin/policy-set/validate", { body })
    const seq = ++generation
    runButton.disabled = true
    result.replaceChildren(note("正在比较基线与候选策略…"))
    try {
      const suite = jsonObject(text.value)
      const response = await api("admin/policy-set/review", { body: { ...body, scenarios: suite } })
      if (seq !== generation) return
      const report = verifyReport(response, tenant, base.revision, suite)
      result.replaceChildren(reportView(report, suite, target))
      hadReport = true
      return report
    } catch (e) {
      if (seq !== generation) return
      result.replaceChildren(
        el("p", "error", e.status === 409 ? "报告已过期，基线版本已变更。" : "回归未完成 · " + e.message),
      )
      throw e
    } finally {
      if (seq === generation) runButton.disabled = false
    }
  }
  return { node: el("div", "stack regression", controls, result), reset, hasSuite, evaluate }
}
