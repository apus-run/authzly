// Browser projections only. Authorization and policy validation stay in Go.
export function revision(value) {
  if (!Number.isSafeInteger(value) || value < 1) throw Error("版本缺失或超出安全整数范围")
  return value
}

export function parse(text) {
  return JSON.parse(text, (_, value) => {
    if (
      typeof value === "number" &&
      (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value)))
    ) {
      throw Error("数值超出安全范围，请使用 CLI 核对原文")
    }
    return value
  })
}

function object(x) {
  return x !== null && typeof x === "object" && !Array.isArray(x)
}

function fields(x, keys) {
  if (!object(x) || Object.keys(x).some((k) => !keys.includes(k))) {
    throw Error("文档结构不兼容或包含未知字段，请核对原文")
  }
}

export function documentSet(set) {
  fields(set, ["resources", "policies"])
  for (const [items, key] of [
    [set.resources, "kind"],
    [set.policies, "id"],
  ]) {
    if (!Array.isArray(items)) throw Error("需要 resources 和 policies 数组")
    const seen = new Set()
    for (const item of items) {
      const id = item?.[key]
      if (typeof id !== "string" || !id.trim() || seen.has(id)) throw Error(key + " 为空或重复 " + id)
      seen.add(id)
      if (!Array.isArray(item.actions) || item.actions.some((a) => typeof a !== "string"))
        throw Error("actions 必须是字符串数组")
    }
  }
  for (const r of set.resources) {
    fields(r, ["kind", "actions", "resource_schema", "subject_schema", "env_schema"])
    for (const s of [r.subject_schema, r.resource_schema, r.env_schema]) {
      if (s != null && !object(s)) throw Error("属性约束需要 JSON 对象")
      for (const f of Object.values(s ?? {})) fields(f, ["type", "source", "required", "enum", "overridable"])
    }
  }
  for (const p of set.policies) {
    fields(p, [
      "id",
      "name",
      "description",
      "enabled",
      "priority",
      "effect",
      "actions",
      "subjects",
      "resources",
      "condition",
      "valid_from",
      "expires_at",
    ])
    if (!["allow", "deny"].includes(p.effect) || typeof p.enabled !== "boolean")
      throw Error("请明确指定 effect 与 enabled")
    for (const list of [p.subjects, p.resources]) {
      if (!Array.isArray(list)) throw Error("请填写主体和资源选择器")
      for (const s of list) {
        fields(s, ["kind", "id"])
        if (typeof s.kind !== "string" || typeof s.id !== "string") throw Error("选择器需要 kind 和 id")
      }
    }
  }
  return set
}

export function grants(rows) {
  return (rows ?? []).map((r, i) => {
    const role = r.RoleCode ?? r.role_code
    const resource = r.Resource ?? r.resource
    const action = r.Action ?? r.action
    const effect = r.Effect ?? r.effect
    if (!role || !resource || !action || !["allow", "deny"].includes(effect))
      throw Error("角色授权格式不兼容")
    return {
      id: String(i),
      enabled: true,
      effect,
      subjects: [{ kind: "role", id: role }],
      resources: [{ kind: resource, id: "*" }],
      actions: [action],
      direct: r,
    }
  })
}

// Store wildcard entries once, merge only for visible cells.
export function matrix(policies, kind) {
  const rows = new Map()
  for (const p of policies) {
    if (!p.enabled || !p.resources.some((s) => s.kind === kind || s.kind === "*")) continue
    for (const s of p.subjects) {
      const name = s.kind + ":" + s.id
      if (!rows.has(name)) rows.set(name, new Map())
      const row = rows.get(name)
      for (const a of p.actions) {
        if (!row.has(a)) row.set(a, [])
        row.get(a).push(p)
      }
    }
  }
  return rows
}

export function cell(row, action) {
  const rules = new Set([...(row.get(action) ?? []), ...(row.get("*") ?? [])])
  return [...rules].sort(
    (a, b) => (a.priority || 0) - (b.priority || 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
  )
}

// Object keys are unordered. Preserve array order in the document review.
function sameJSON(a, b) {
  if (a === b) return true
  if (Array.isArray(a)) {
    return Array.isArray(b) && a.length === b.length && a.every((v, i) => sameJSON(v, b[i]))
  }
  if (!object(a) || !object(b)) return false
  const keys = Object.keys(a)
  return (
    keys.length === Object.keys(b).length && keys.every((k) => Object.hasOwn(b, k) && sameJSON(a[k], b[k]))
  )
}

export function diff(base, next) {
  const result = []
  for (const [group, key] of [
    ["resources", "kind"],
    ["policies", "id"],
  ]) {
    const old = new Map(base[group].map((x) => [x[key], x]))
    for (const after of next[group]) {
      const id = after[key],
        before = old.get(id)
      old.delete(id)
      if (!sameJSON(before, after)) {
        result.push({ group, id, op: before ? "修改" : "新增", before, after })
      }
    }
    for (const [id, before] of old) result.push({ group, id, op: "删除", before })
  }
  return result
}

export function checkInput(input, tenant, catalog = []) {
  fields(input, [
    "tenant_id",
    "subject",
    "resource",
    "subject_kind",
    "resource_kind",
    "action",
    "subject_attrs",
    "resource_attrs",
    "context_attrs",
    "explain",
  ])
  if (!tenant || (input.tenant_id !== undefined && input.tenant_id !== tenant)) throw Error("目标租户不一致")
  for (const k of ["subject", "resource", "action"]) {
    if (typeof input[k] !== "string" || !input[k].trim()) throw Error("请填写 " + k)
  }
  if (input.subject_kind !== undefined || input.resource_kind !== undefined) {
    if (![input.subject_kind, input.resource_kind].every((x) => typeof x === "string" && x.trim()))
      throw Error("请同时提供主体和资源类型")
  }
  const type = catalog.find((x) => x.kind === input.resource_kind)
  for (const [key, schema, reserved] of [
    ["subject_attrs", type?.subject_schema, ["id", "kind", "roles"]],
    ["resource_attrs", type?.resource_schema, ["id", "kind"]],
    ["context_attrs", type?.env_schema, ["time"]],
  ]) {
    const attrs = input[key]
    if (attrs !== undefined && !object(attrs)) throw Error(key + " 需要 JSON 对象")
    for (const [name, value] of Object.entries(attrs ?? {})) {
      const field = schema?.[name]
      if (reserved.includes(name) || field?.source === "managed") throw Error(name + " 由服务端提供")
      if (
        field &&
        (field.type === "int"
          ? !Number.isSafeInteger(value)
          : typeof value !== (field.type === "bool" ? "boolean" : field.type))
      )
        throw Error(name + " 类型不符")
    }
  }
  return { ...input, tenant_id: tenant, explain: true }
}

export function batch(items, tenant, catalog) {
  if (!Array.isArray(items) || !items.length || items.length > 100) throw Error("每批需要 1–100 项")
  return items.map((x) => checkInput(x, tenant, catalog))
}

export function verify(items, results, simulation = false) {
  if (!Array.isArray(results) || results.length !== items.length) throw Error("响应数量不一致")
  results.forEach((result, i) => {
    if (
      typeof result?.[simulation ? "matched" : "allowed"] !== "boolean" ||
      (result.typed ?? false) !== Boolean(items[i].resource_kind)
    )
      throw Error("响应不兼容，请核对节点版本和 typed 标记")
  })
  return results
}

// Only normalize known DTO fields. User-defined attribute keys and selectors stay untouched.
const collections = {
  roles: ["code name", "description"],
  bindings: ["subject_id role_code", "valid_from expires_at"],
  overrides: ["subject_id resource action effect", "valid_from expires_at reason"],
  inclusions: ["parent_role_code child_role_code"],
  policies: ["role_code resource action effect"],
  tenants: ["id name status decision_mode"],
  apps: ["key_id name status", "rate_limit created_at expires_at"],
}

export function records(data, collection, tenant) {
  const rows = data?.[collection]
  if (rows === null) return []
  if (!Array.isArray(rows) || !Object.hasOwn(collections, collection))
    throw Error("管理接口返回的列表格式不兼容")
  const [required, optional = ""] = collections[collection]
  const keys = required.split(" ")
  const names = (required + (optional ? " " + optional : "")).split(" ").map((key) => [
    key,
    key
      .split("_")
      .map((k) => (k === "id" ? "ID" : k[0].toUpperCase() + k.slice(1)))
      .join(""),
  ])
  return rows.map((row) => {
    const id = row?.tenant_id ?? row?.TenantID
    if (tenant && id && id !== tenant) throw Error("响应租户不一致")
    const result = {}
    for (const [key, goName] of names) result[key] = row?.[key] ?? row?.[goName] ?? undefined
    if (
      keys.some((k) => typeof result[k] !== "string" || !result[k]) ||
      (result.effect && !["allow", "deny"].includes(result.effect))
    )
      throw Error("管理记录缺少标识或格式不兼容")
    return result
  })
}

export function segment(value) {
  if (!value || value === "." || value === ".." || /[\\/\u0000-\u001f]/.test(value))
    throw Error("该标识不能用作单个路径段，请检查斜线、点和控制字符")
  return encodeURIComponent(value)
}

export function entityKey(kind, id) {
  if (!id?.trim()) throw Error("请填写标识")
  if (kind?.trim() && !/^[a-zA-Z][a-zA-Z0-9_.-]*$/.test(kind.trim()))
    throw Error("类型须以字母开头，仅允许字母、数字、点、下划线和连字符")
  return kind?.trim() ? kind.trim() + ":" + id.trim() : id.trim()
}

export function validity(from, to) {
  const window = {}
  if (from) window.valid_from = new Date(from).toISOString()
  if (to) window.expires_at = new Date(to).toISOString()
  if (from && to && window.valid_from >= window.expires_at) throw Error("结束时间必须晚于开始时间")
  return window
}

export function windowState(rule, now = Date.now()) {
  if (rule.expires_at && Date.parse(rule.expires_at) <= now) return "已到期"
  if (rule.valid_from && Date.parse(rule.valid_from) > now) return "未生效"
  return rule.expires_at ? "有效期内" : "长期"
}

export function jsonObject(text) {
  const obj = parse(text)
  if (!object(obj)) throw Error("请填写 JSON 对象")
  return obj
}

// One reverse BFS for all changed roles. Store a single shortest path as
// next-hop pointers so deep, shared role graphs stay linear in memory.
function rolePaths(roles, inclusions) {
  const parents = new Map()
  for (const { parent_role_code: parent, child_role_code: child } of inclusions ?? []) {
    if (!parents.has(child)) parents.set(child, [])
    parents.get(child).push(parent)
  }
  const paths = new Map()
  for (const role of roles) paths.set(role, null)
  for (const current of paths.keys()) {
    for (const parent of parents.get(current) ?? []) if (!paths.has(parent)) paths.set(parent, current)
  }
  return paths
}

export function rolePath(paths, role) {
  const result = [role]
  while (paths.get(role)) {
    role = paths.get(role)
    result.push(role)
  }
  return result
}

// These are candidate bindings regardless of validity or subsequent decisions.
export function roleImpact(role, inclusions, bindings, policies) {
  const paths = rolePaths([role], inclusions)
  const subjects = new Set()
  let direct = 0
  for (const b of bindings ?? []) {
    if (b.role_code === role) direct++
    if (paths.has(b.role_code)) subjects.add(b.subject_id)
  }
  const references = policies
    ?.filter((p) => p.subjects.some((s) => s.kind === "role" && (s.id === role || s.id === "*")))
    .map((p) => p.id)
  return {
    paths,
    roles: inclusions ? [...paths.keys()].slice(1) : undefined,
    direct: bindings ? direct : undefined,
    subjects: bindings && inclusions ? [...subjects] : undefined,
    references,
  }
}

// A resource change may remove actions only after its policy references have changed.
export function changeResource(set, kind, after) {
  const existing = set.resources.find((r) => r.kind === kind)
  if (
    after &&
    (!after.kind.trim() ||
      !after.actions.length ||
      after.actions.some((a) => !a.trim()) ||
      new Set(after.actions).size !== after.actions.length)
  )
    throw Error("请填写资源类型和不重复的动作")
  if (!existing && after && set.resources.some((r) => r.kind === after.kind)) throw Error("该资源类型已存在")
  if (existing && after && after.kind !== kind) throw Error("无法直接更改资源类型标识")
  if (existing) {
    const refs = set.policies.filter(
      (p) =>
        p.resources.some((r) => r.kind === kind) &&
        (!after || p.actions.some((a) => a !== "*" && !after.actions.includes(a))),
    )
    if (refs.length) throw Error("请先调整引用该资源或动作的策略 " + refs.map((p) => p.id).join("、"))
  }
  const resources = set.resources.slice()
  if (existing) resources.splice(resources.indexOf(existing), 1, ...(after ? [after] : []))
  else if (after) resources.push(after)
  return documentSet({ ...set, resources })
}

// Include both removed and introduced selectors, plus unchanged rules whose
// resource schema was edited. No inference from role membership to access.
export function policyImpact(base, next, entries = diff(base, next)) {
  const resources = new Set(),
    policies = new Set(),
    roles = new Set(),
    subjects = new Set(),
    wildcards = new Set()
  for (const change of entries) (change.group === "policies" ? policies : resources).add(change.id)
  for (const set of [base, next]) {
    for (const p of set.policies) {
      if (!p.enabled || (!policies.has(p.id) && !p.resources.some((r) => resources.has(r.kind)))) continue
      for (const s of p.subjects) {
        if (s.id === "*") wildcards.add(s.kind)
        else if (s.kind === "role") roles.add(s.id)
        else subjects.add(s.kind + ":" + s.id)
      }
    }
  }
  return { resources, policies, roles, subjects, wildcards }
}

export function candidateBindings(impact, links, bindings) {
  const paths = rolePaths(impact.roles, links)
  const subjects = new Set(impact.subjects)
  const rows = []
  const everyRole = impact.wildcards.has("role")
  for (const b of bindings ?? []) {
    if (!everyRole && !paths.has(b.role_code)) continue
    rows.push(b)
    subjects.add(b.subject_id)
  }
  return { paths, subjects, rows }
}

export function expiring(rows, days, now = Date.now()) {
  const end = now + days * 86400000
  return rows
    .filter((r) => {
      const at = Date.parse(r.expires_at)
      return at > now && at <= end
    })
    .sort((a, b) => Date.parse(a.expires_at) - Date.parse(b.expires_at))
}

// Legacy keys are opaque. For an old row only an explicitly supplied kind
// may remove a prefix, even when both keys happen to contain a colon.
export function auditInput(d, tenant, choice = {}) {
  if (d.tenant_id !== tenant) throw Error("审计租户不一致")
  const mode = d.request_mode || choice.mode
  if (!["typed", "legacy"].includes(mode)) throw Error("请选择原始请求类型")
  const seed = { action: d.action }
  for (const [name, key] of [
    ["subject", d.subject_id],
    ["resource", d.resource],
  ]) {
    const kind = d.request_mode ? d[name + "_kind"] : choice[name + "_kind"]
    if (typeof key !== "string" || !key.trim()) throw Error("审计标识不完整")
    if (mode === "typed") {
      if (!kind || !/^[a-zA-Z][a-zA-Z0-9_.-]*$/.test(kind) || !key.startsWith(kind + ":"))
        throw Error("请填写与组合键一致的原始类型")
      seed[name + "_kind"] = kind
    } else if (kind) throw Error("传统请求与类型字段不一致")
    const raw = mode === "typed" ? key.slice(kind.length + 1) : key
    if (!raw.trim() || (d.request_mode && raw !== d[name + "_raw_id"]))
      throw Error("原始 ID 与审计组合键不一致")
    seed[name] = raw
  }
  return { ...checkInput(seed, tenant), audit: d }
}

export function verifyReport(report, tenant, base, suite) {
  const rows = report?.results
  function validRow(row, i) {
    const test = suite.cases[i]
    const valid = (o) =>
      ["allow", "deny", "error"].includes(o?.effect) &&
      (o.matched_policy_id === undefined || typeof o.matched_policy_id === "string")
    if (
      typeof test?.allow !== "boolean" ||
      row?.name !== test.name ||
      !valid(row?.before) ||
      !valid(row?.after)
    )
      return false
    const { before, after } = row
    const changed = before.effect !== after.effect || before.matched_policy_id !== after.matched_policy_id
    const passed =
      after.effect === (test.allow ? "allow" : "deny") &&
      (!test.matched_policy_id || test.matched_policy_id === after.matched_policy_id)
    return row.changed === changed && row.passed === passed
  }
  if (
    report?.tenant_id !== tenant ||
    report?.revision !== base ||
    !Array.isArray(rows) ||
    !Array.isArray(suite?.cases) ||
    !rows.length ||
    rows.length !== suite.cases.length ||
    report.scenario_count !== rows.length ||
    !Number.isFinite(Date.parse(report.evaluated_at)) ||
    !rows.every(validRow) ||
    report.failed !== rows.filter((r) => !r.passed).length ||
    report.changed !== rows.filter((r) => r.changed).length
  )
    throw Error("回归报告与当前租户、基线或测试场景不符，请重新运行")
  return report
}
