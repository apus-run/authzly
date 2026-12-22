import {
  batch,
  cell,
  checkInput,
  changeResource,
  jsonObject,
  entityKey,
  diff,
  documentSet,
  grants,
  matrix,
  parse,
  revision,
  verify,
} from "./model.js"

import {
  $,
  pretty,
  time,
  rev,
  el,
  row,
  panel,
  note,
  code,
  title,
  field,
  empty,
  button,
  input,
  area,
  select,
  dataTable,
  show,
  notify,
  run,
  required,
  table,
} from "./ui.js"
import { management } from "./management.js"
import { auditPage, evidence, historical, impactPanel, regressionPanel } from "./review.js"

const pageShell = $("#page-shell"),
  dialog = $("dialog"),
  htmx = window.htmx
let view = $("#view")

// HTMX writes the initial path even with history disabled. Keep the console
// stateless and leave unrelated storage entries untouched.
try {
  const pathKey = "htmx-current-path-for-history"
  if (sessionStorage.getItem(pathKey) === location.pathname + location.search)
    sessionStorage.removeItem(pathKey)
} catch {
  // The console also works when browser storage is blocked.
}

const pages = {
  overview: managed("overview"),
  subjects: managed("subjects"),
  roles: managed("roles"),
  attributes: managed("attributes"),
  resources: () => policies(undefined, true),
  matrix: permissions,
  policies,
  history: historyPage,
  debug,
  audit,
  tenants: managed("tenants"),
  apps: managed("apps"),
}
const navigation = new Map(
  Array.from($("nav").querySelectorAll("button[data-page]"), (item) => [item.dataset.page, item]),
)
let tenant,
  key,
  page,
  pageArg,
  switchDraft,
  access,
  scope,
  dirty = false,
  writing = false,
  published,
  catalog = []

function cancel() {
  scope?.abort()
  htmx.trigger(pageShell, "htmx:abort")
  scope = new AbortController()
  dialog.close()
  $("#detail").replaceChildren()
  notify()
}
function leave() {
  return !writing && (!dirty || confirm("放弃未发布的草稿？请先复制需要保留的内容。"))
}
function disconnect(reason = "") {
  cancel()
  key = tenant = access = published = pageArg = switchDraft = undefined
  setBusy(false)
  catalog = []
  dirty = writing = false
  $("#workspace").hidden = true
  $("#connect").hidden = false
  $("#loginError").textContent = reason
  $("#session").replaceChildren()
  $("#version").textContent = ""
  view.replaceChildren()
  $("#login").reset()
  $("#login").elements.tenant.focus()
}

async function api(path, { params = {}, body, method = body ? "POST" : "GET", id } = {}) {
  // Browser headers cannot encode arbitrary Unicode. The middleware also reads tenant_id.
  const headers = {}
  if (/^[ -~]+$/.test(tenant)) headers["X-Tenant-ID"] = tenant
  if (key) headers.Authorization = "Bearer " + key
  if (id) headers["X-Request-ID"] = id
  if (body) headers["Content-Type"] = "application/json"
  const query = new URLSearchParams({ ...params, tenant_id: tenant })
  const current = scope
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 30000)
  const abort = () => controller.abort()
  current.signal.addEventListener("abort", abort, { once: true })
  try {
    const res = await fetch("/api/v1/" + path + "?" + query, {
      method,
      headers,
      body: JSON.stringify(body),
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      mode: "same-origin",
      signal: controller.signal,
    })
    const text = await res.text()
    current.signal.throwIfAborted()
    if (res.status === 401) {
      disconnect("凭证无效或已过期，请重新连接。")
      current.signal.throwIfAborted()
    }
    const tip = {
      403: "无权访问或租户不匹配",
      404: "资源不存在或节点不支持此接口",
      409: "操作冲突，请核对当前记录或版本",
      429: "请求过多，请稍后重试",
    }[res.status]
    if (!res.ok) {
      let msg
      try {
        msg = JSON.parse(text).msg
      } catch {
        /* non-JSON proxy errors */
      }
      throw Object.assign(Error([res.status, tip, msg || res.statusText].filter(Boolean).join(" · ")), {
        status: res.status,
        reason: msg,
      })
    }
    const response = parse(text)
    if (response.code !== 200 || !response.data) throw Error("接口响应不兼容")
    return response.data
  } catch (e) {
    current.signal.throwIfAborted()
    if (controller.signal.aborted) throw Error("请求超时")
    throw e
  } finally {
    clearTimeout(timeout)
    current.signal.removeEventListener("abort", abort)
  }
}
function can(op) {
  if (access?.legacy) return op !== "ListOperationLogs" && (op.startsWith("Get") || op.startsWith("List"))
  return access?.operations?.[op] === true
}

function admin(op, path, params) {
  if (!can(op)) throw Error("无权查看此项或服务未启用，当前连接仅能访问已获准的数据。")
  return api("admin/" + path, { params })
}

function managed(name) {
  return (arg) =>
    management({
      view,
      tenant,
      access,
      api,
      cancel,
      admin,
      can,
      openPage,
      currentSet,
      submitChange,
      switchTenant,
    })[name](arg)
}

async function loadAccess() {
  try {
    const info = await api("authz/control-access")
    if (
      info.tenant_id !== tenant ||
      typeof info.auth_enabled !== "boolean" ||
      !info.operations ||
      typeof info.operations !== "object" ||
      Array.isArray(info.operations)
    )
      throw Error("管理权限响应不兼容或租户不匹配")
    return info
  } catch (e) {
    if (e.name === "AbortError") throw e
    return e.status === 404
      ? { legacy: true, warning: "旧节点未提供权限查询，管理功能只读。" }
      : { warning: "无法读取管理权限，已停用管理操作。请刷新重试。" + e.message }
  }
}

function setBusy(value) {
  writing = value
  $("#workspace").inert = $("#session").inert = dialog.inert = value
}
dialog.addEventListener("cancel", (e) => {
  if (writing) e.preventDefault()
})

function requestID() {
  return "console-" + Array.from(crypto.getRandomValues(new Uint32Array(4)), (n) => n.toString(16)).join("-")
}

async function submitChange({ op, path, method, body, label, next = page, arg, done }) {
  if (writing) return
  if (!can(op)) throw Error("当前连接无权执行此操作，请刷新权限。")
  const id = requestID()
  setBusy(true)
  $("#dialogError").textContent = ""
  dialog.setAttribute("aria-busy", "true")
  try {
    const answer = await api("admin/" + path, { method, body, id })
    if (tenant === "system") access = undefined
    const message = label + "成功" + (answer.revision ? " · " + rev(answer.revision) : "")
    openPage(next, arg, message)
    done?.(answer)
  } catch (e) {
    if (e.name === "AbortError") return
    const unknown = !e.status || e.status >= 500 || e.status === 408
    if (unknown || e.status === 403) {
      if (e.status === 403) access = undefined
      dialog.close()
      notify(
        e.message +
          " · 请求 " +
          id +
          (unknown ? " · 提交结果未知，请先刷新核对，勿重复提交。" : " · 请刷新权限。"),
        true,
      )
      return
    }
    throw e
  } finally {
    setBusy(false)
    dialog.removeAttribute("aria-busy")
  }
}

const checkRoute = (fn) => () => {
  if (leave()) fn()
}
function navigate(name) {
  if (switchDraft && (name === "resources" || name === "policies")) {
    switchDraft(name)
    return
  }
  if (leave()) openPage(name)
  else $("#compactNav select").value = page
}
function markPage(name, arg) {
  page = name
  pageArg = arg
  $("#compactNav select").value = page
  window.history.replaceState(null, "", "#" + name)
  for (const item of navigation.values())
    item.setAttribute("aria-current", String(item.dataset.page === name))
  const item = navigation.get(name)
  $("#title").textContent = item.dataset.title
  $("#page-group").textContent = item.dataset.group
}

pageShell.addEventListener("htmx:beforeSwap", (event) => {
  const { target, xhr } = event.detail
  if (target !== pageShell) return
  // A late response or a proxy redirect must never replace the current page.
  const expected = new URL("/console/views/" + page, location.origin)
  if (
    xhr.responseURL !== expected.href ||
    xhr.status !== 200 ||
    !xhr.getResponseHeader("Content-Type")?.startsWith("text/html")
  )
    event.preventDefault()
})

async function loadPageFrame(name, current) {
  const previous = pageShell.querySelector("[data-page-frame]")
  try {
    await htmx.ajax("GET", "/console/views/" + name, {
      source: pageShell,
      target: pageShell,
      swap: "innerHTML settle:0ms",
    })
  } catch {
    current.signal.throwIfAborted()
    throw Error("无法加载控制台页面，请刷新重试。")
  }
  current.signal.throwIfAborted()
  const frame = pageShell.querySelector("[data-page-frame]")
  if (frame === previous || frame?.dataset.pageFrame !== name) throw Error("控制台页面加载失败，请刷新重试。")
  view = $("#view")
  view.replaceChildren()
  $("#title").focus({ preventScroll: true })
}

function openPage(name, arg, message = "") {
  cancel()
  switchDraft = undefined
  dirty = false
  markPage(name, arg)
  $("#version").textContent = ""
  view.replaceChildren(note("正在加载页面…"))
  window.scrollTo(0, 0)
  notify(message)
  $("#title").focus({ preventScroll: true })
  const current = scope
  run(async () => {
    await loadPageFrame(name, current)
    notify(message)
    if (!access) {
      view.replaceChildren(note("正在核对管理权限…"))
      const info = await loadAccess()
      current.signal.throwIfAborted()
      access = info
      view.replaceChildren()
    }
    if (access.warning) view.append(el("p", "warning", access.warning))
    await pages[name](arg)
  })
}
for (const [name, item] of navigation) item.onclick = () => run(() => navigate(name))
$("#compactNav select").onchange = (e) => {
  run(() => navigate(e.target.value))
}
pageShell.addEventListener("click", (event) => {
  if (event.target.closest("#refresh") && leave()) {
    access = undefined
    openPage(page, pageArg)
  }
})
$("#login").onsubmit = (e) => {
  e.preventDefault()
  const form = e.target
  const id = form.elements.tenant.value.trim(),
    token = $("#credential").value.trim()
  if (!id) return ($("#loginError").textContent = "请填写租户 ID")
  if (token && !window.isSecureContext)
    return ($("#loginError").textContent = "发送密钥需要 HTTPS 或本机回环地址")
  key = token.replace(/^Bearer +/i, "")
  form.reset()
  $("#connect").hidden = true
  $("#workspace").hidden = false
  const name = location.hash.slice(1)
  switchTenant(id, Object.hasOwn(pages, name) ? name : "overview")
}
function switchTenant(id, name = "overview") {
  tenant = id
  access = published = undefined
  catalog = []
  $("#session").replaceChildren(
    el("b", "", tenant),
    button(
      "切换 / 断开",
      checkRoute(() => disconnect()),
    ),
  )
  openPage(name)
}
window.onbeforeunload = (e) => {
  if (dirty || writing) {
    e.preventDefault()
    e.returnValue = true
  }
}
window.onpagehide = () => disconnect()

async function currentSet() {
  catalog = []
  const data = await admin("GetPolicySet", "policy-set")
  revision(data.revision)
  documentSet(data.policy_set)
  catalog = data.policy_set.resources
  $("#version").textContent =
    "读取 " + rev(data.revision) + " · " + new Date().toLocaleTimeString("zh-CN", { hour12: false })
  return data
}
async function block(parent, label, fn) {
  const box = panel(title(label), note("读取中…"))
  parent.append(box)
  try {
    const content = await fn()
    box.lastChild.replaceWith(content)
  } catch (e) {
    box.lastChild.replaceWith(el("p", "error", e.message))
  }
}
function list(value) {
  return value?.length ? code(value) : empty("没有记录")
}
function permissions(mode) {
  mode ??= can("GetPolicySet")
    ? "统一策略"
    : can("ListRolePolicies")
      ? "角色直接授权"
      : can("ListABACPolicies")
        ? "旧 ABAC"
        : "统一策略"
  const modes = ["统一策略", "角色直接授权", "旧 ABAC"]
  const tabs = row(...modes.map((x) => button(x, () => openPage("matrix", x), mode === x ? "active" : "")))
  view.append(tabs, note("矩阵只展示已启用的声明。条件、继承和主体覆盖可能改变结果，请用真实请求调试。"))
  const loading = note("读取中…")
  view.append(loading)
  return load().finally(() => loading.remove())
  async function load() {
    if (mode === modes[2]) {
      view.append(list((await admin("ListABACPolicies", "abac-policies")).policies))
      return
    }
    const direct = mode === modes[1]
    let types, rules
    if (direct) {
      rules = grants((await admin("ListRolePolicies", "roles/policies")).policies)
      types = [...new Set(rules.map((p) => p.resources[0].kind))]
    } else {
      rules = (await currentSet()).policy_set.policies
      types = catalog.map((r) => r.kind)
    }
    if (!types.length) {
      view.append(
        panel(
          empty(direct ? "暂无角色授权" : "暂无资源类型"),
          direct
            ? button("管理角色", () => openPage("roles"))
            : button("创建策略草稿", () => openPage("resources"), "primary"),
        ),
      )
      return
    }
    const kind = select(types),
      search = input("", "筛选主体或角色"),
      grid = el("div")
    const filter = input("", "筛选动作")
    let rows, actions, start, col
    search.setAttribute("aria-label", "筛选主体或角色")
    filter.setAttribute("aria-label", "筛选动作")
    view.append(row(field(direct ? "资源" : "资源类型", kind), search, filter), grid)
    function rebuild() {
      rows = matrix(rules, kind.value)
      actions = direct
        ? [...new Set([...rows.values()].flatMap((r) => [...r.keys()]))]
        : catalog.find((r) => r.kind === kind.value).actions
      reset()
    }
    function reset() {
      start = col = 0
      draw()
    }
    function draw() {
      const names = [...rows.keys()].filter((x) => x.includes(search.value))
      const all = actions.filter((a) => a.includes(filter.value))
      const columns = all.slice(col, col + 6)
      const lines = names.slice(start, start + 25).map((name) => [
        name,
        ...columns.map((action) => {
          const matches = cell(rows.get(name), action)
          if (!matches.length) return el("span", "muted", "—")
          const effect = matches.every((p) => p.effect === matches[0].effect) ? matches[0].effect : "both"
          const tags = []
          if (matches.some((p) => p.condition)) tags.push("条件")
          if (matches.some((p) => p.valid_from || p.expires_at)) tags.push("时限")
          if (matches.some((p) => p.resources.some((r) => r.kind === kind.value && r.id !== "*")))
            tags.push("实例")
          const b = button(
            [{ allow: "允许", deny: "拒绝", both: "两种效果" }[effect], ...tags].join(" · "),
            () => sources(name, kind.value, action, matches),
            effect,
          )
          b.setAttribute("aria-label", [name, action, b.textContent].join(" "))
          return b
        }),
      ])
      const controls = row(names.length + " 个主体 · " + all.length + " 个动作")
      function step(label, available, move) {
        if (available)
          controls.append(
            button(label, () => {
              move()
              draw()
            }),
          )
      }
      step("前一组动作", col > 0, () => (col -= 6))
      step("后一组动作", col + 6 < all.length, () => (col += 6))
      step("上一页", start > 0, () => (start -= 25))
      step("下一页", start + 25 < names.length, () => (start += 25))
      grid.replaceChildren(
        lines.length && columns.length
          ? dataTable([direct ? "角色" : "主体选择器", ...columns], lines, true)
          : empty("没有匹配的声明"),
        controls,
        note("— 当前筛选下未声明。选择单元格查看原始规则。"),
      )
    }
    kind.onchange = rebuild
    search.oninput = filter.oninput = reset
    rebuild()
  }
}
function sources(name, kind, action, matches) {
  const host = el("div")
  show(title(name + " / " + kind + " / " + action), host)
  let index = 0
  function more() {
    const part = matches.slice(index, index + 15)
    for (const p of part) {
      const s = p.subjects.find((s) => s.kind + ":" + s.id === name)
      const rs = p.resources.filter((r) => r.kind === kind)
      const seed = { action: action === "*" ? "" : action, resource: kind === "*" ? "" : kind }
      if (!p.direct)
        Object.assign(seed, {
          subject_kind: s.kind === "role" ? "" : s.kind,
          subject: s.kind === "role" || s.id === "*" ? "" : s.id,
          resource_kind: kind,
          resource: rs.length === 1 && rs[0].id !== "*" ? rs[0].id : "",
          expression: p.condition,
        })
      host.append(
        panel(
          title(p.direct ? "角色直接授权" : p.id),
          code(p.direct ?? p),
          row(
            p.direct ? null : button("查看策略", () => openPage("policies", p.id)),
            s.kind === "role" && s.id !== "*" ? button("管理角色", () => openPage("roles", s.id)) : null,
            can("ListPolicyVersions") && !p.direct ? button("版本历史", () => openPage("history")) : null,
            button("带入调试", () => openPage("debug", seed), "primary"),
          ),
        ),
      )
    }
    index += part.length
    if (index < matches.length) {
      const b = button("更多来源", () => {
        b.remove()
        more()
      })
      host.append(b)
    }
  }
  more()
}

function debug(seed = {}) {
  const mode = select(["单次检查", "批量检查", "CEL 试算"])
  const typed = select(["传统 ID", "类型化"], seed.subject_kind || seed.resource_kind ? "类型化" : "传统 ID")
  const keys = ["subject_kind", "resource_kind", "subject", "resource", "action"]
  const labels = ["主体类型", "资源类型", "主体 ID", "资源 ID", "动作"]
  const inputs = Object.fromEntries(keys.map((k) => [k, input(seed[k])]))
  const kinds = row(...keys.slice(0, 2).map((k, i) => field(labels[i], inputs[k])))
  const attrs = area("{}", 4),
    expr = area(seed.expression ?? "", 2),
    many = area("[]", 12)
  const schema = el("div")
  const form = el(
    "div",
    "stack",
    typed,
    kinds,
    row(...keys.slice(2).map((k, i) => field(labels[i + 2], inputs[k]))),
    schema,
    field("属性 JSON · subject_attrs / resource_attrs / context_attrs", attrs),
  )
  const trial = field("候选 CEL 表达式", expr)
  const group = field("检查请求数组 · 1–100 项，同一租户", many)
  const output = panel(title("执行结果"), note("填写输入后运行，使用已发布环境。"))
  const execute = button("运行检查", submit, "primary")
  const editor = panel(mode, form, group, trial, execute)
  view.append(
    note(
      seed.audit
        ? "请补齐未留存的请求属性。本次读取当前策略、绑定与托管属性，结果会另记审计。"
        : "检查与批量检查启用 Explain。CEL 试算只返回表达式结果。",
    ),
    ...(seed.audit ? [historical(seed.audit)] : []),
    el("div", "split", editor, output),
  )
  mode.setAttribute("aria-label", "调试方式")
  typed.setAttribute("aria-label", "请求类型")
  const options = el("datalist")
  options.id = "kinds"
  options.append(...catalog.map((r) => new Option(r.kind, r.kind)))
  const actions = el("datalist")
  actions.id = "actions"
  inputs.resource_kind.setAttribute("list", "kinds")
  inputs.action.setAttribute("list", "actions")
  editor.append(options, actions)
  function update() {
    group.hidden = mode.selectedIndex !== 1
    form.hidden = !group.hidden
    trial.hidden = mode.selectedIndex !== 2
    kinds.hidden = !typed.selectedIndex
    execute.textContent = ["运行检查", "运行批量检查", "试算表达式"][mode.selectedIndex]
    const r = catalog.find((r) => !kinds.hidden && r.kind === inputs.resource_kind.value)
    schema.replaceChildren()
    actions.replaceChildren(...(r?.actions ?? []).map((a) => new Option(a, a)))
    if (r)
      schema.append(el("details", "", el("summary", "", "查看属性定义 · managed 字段由服务端提供"), code(r)))
  }
  update()
  editor.oninput = () => {
    cancel()
    execute.disabled = false
    update()
    output.replaceChildren(title("执行结果"), note("输入已变更，请重新运行。"))
  }
  async function submit() {
    cancel()
    const simulation = !trial.hidden
    output.replaceChildren(title("执行结果"))
    let items
    if (!group.hidden) items = batch(parse(many.value), tenant, catalog)
    else {
      const values = parse(attrs.value)
      if (
        !values ||
        Array.isArray(values) ||
        typeof values !== "object" ||
        Object.keys(values).some((k) => !["subject_attrs", "resource_attrs", "context_attrs"].includes(k))
      )
        throw Error("属性必须放在对应的 *_attrs 对象中")
      for (const k of keys.slice(kinds.hidden ? 2 : 0)) values[k] = inputs[k].value
      items = [checkInput(values, tenant, catalog)]
    }
    const path = ["check", "batch-check", "simulate"][mode.selectedIndex]
    const body = simulation
      ? { expression: expr.value, input: items[0] }
      : group.hidden
        ? items[0]
        : { items }
    const pending = note("检查中…")
    output.append(pending)
    execute.disabled = true
    try {
      const result = await api("authz/" + path, { body, id: requestID() })
      const answers = verify(items, group.hidden ? [result] : result.results, simulation)
      answers.forEach((d, i) => {
        const label = simulation
          ? "表达式为 " + d.matched
          : (d.allowed ? "允许" : "拒绝") + " · " + rev(d.revision)
        const item = items[i]
        output.append(
          el("h3", simulation ? "" : d.allowed ? "allow" : "deny", i + 1 + ". " + label),
          note(
            [
              entityKey(item.subject_kind, item.subject),
              entityKey(item.resource_kind, item.resource),
              item.action,
            ].join(" / "),
          ),
          simulation ? code(d) : evidence(d, items.length === 1 ? { can, openPage } : undefined),
        )
        if (!simulation) output.append(el("details", "", el("summary", "", "原始决策与 Trace"), code(d)))
        if (!simulation && items.length === 1) {
          if (seed.audit) {
            const same = keys.every((k) => item[k] === seed[k])
            const past = seed.audit.allowed ? "允许" : "拒绝"
            const message = same
              ? "历史" + past + " · 当前" + (d.allowed ? "允许" : "拒绝") + "。请同时核对版本和属性。"
              : "请求标识或动作已调整，当前结果仅供参考。"
            output.append(el("p", "history-result", message))
          }
          const key = entityKey(item.subject_kind, item.subject)
          const policyID = !d.sources?.length && item.resource_kind && d.matched_policy_id
          const identity = {
            subject: item.subject,
            subject_kind: item.subject_kind,
            resource: item.resource,
            resource_kind: item.resource_kind,
            action: item.action,
          }
          output.append(
            row(
              button("查看主体授权", () => openPage("subjects", identity)),
              can("GetAttributes")
                ? button("资源属性", () => openPage("attributes", { ...identity, type: "resource" }))
                : null,
              can("ListAuditLogs") ? button("查看主体审计", () => openPage("audit", { subject: key })) : null,
              policyID && can("GetPolicySet")
                ? button("查看当前策略", () => openPage("policies", policyID))
                : null,
            ),
          )
        }
        if (!simulation && published && d.revision !== published) {
          output.append(
            note(
              !d.revision
                ? "未返回决策版本"
                : d.revision < published
                  ? "尚未观察到新版本"
                  : "版本已推进，角色与授权变更也会更新版本",
            ),
          )
        }
      })
    } finally {
      pending.remove()
      execute.disabled = false
    }
  }
}

function changes(base, next) {
  const host = el("div", "changes")
  const entries = diff(base, next)
  host.dataset.count = entries.length
  host.append(
    title(entries.length + " 项声明差异"),
    note("核对声明与影响范围。场景回归只比较提供的样本，发布后请检查实际请求。"),
  )
  if (!next.policies.length) host.append(el("b", "deny", "目标策略集没有策略"))
  for (const x of entries) {
    const p = x.after,
      old = x.before
    const risks = []
    if (old?.effect === "deny" && (!p?.enabled || p.effect !== "deny")) risks.push("移除拒绝")
    if (old?.condition && !p?.condition && p?.enabled) risks.push("移除条件")
    else if (old?.condition && p?.condition && old.condition !== p.condition) risks.push("修改条件")
    if (p?.enabled === false) risks.push("停用")
    if (
      p &&
      [...p.actions, ...(p.subjects ?? []), ...(p.resources ?? [])].some((v) => v === "*" || v.id === "*")
    )
      risks.push("通配")
    if (old?.actions.some((a) => !p?.actions.includes(a))) risks.push("移除动作")
    const line = el(
      "details",
      "",
      el("summary", "", x.op + " · " + x.group + " / " + x.id, el("b", "deny", " " + risks.join("、"))),
    )
    line.ontoggle = () => {
      if (line.open && !line.querySelector("pre")) line.append(code({ 原文: old, 目标: p }))
    }
    host.append(line)
  }
  if (entries.length) host.append(impactPanel(base, next, entries, { tenant, can, admin }))
  return host
}

async function commit(base, next, target, failed) {
  if (writing) return
  if (!next) throw Error("请先校验当前草稿")
  const rollback = target !== undefined
  if (!can(rollback ? "RollbackPolicySet" : "ReplacePolicySet")) throw Error("无权执行此操作，请刷新权限。")
  const action = rollback ? "回滚" : "发布"
  if (
    !confirm(
      "租户 " +
        tenant +
        " · 基线 " +
        rev(base.revision) +
        "\n确认" +
        action +
        (rollback ? "到 " + rev(target) : "整个统一策略集") +
        "？此操作将产生新版本。",
    )
  )
    return
  const id = requestID()
  dialog.close()
  setBusy(true)
  notify("提交中…")
  try {
    const body = { tenant_id: tenant, revision: base.revision }
    if (rollback) body.target_revision = target
    else body.policy_set = next
    const answer = await api("admin/policy-set" + (rollback ? "/rollback" : ""), {
      method: rollback ? "POST" : "PUT",
      body,
      id,
    })
    published = revision(answer.revision)
    catalog = next.resources
    openPage(
      can("ListPolicyVersions") ? "history" : "overview",
      undefined,
      action + "成功 · " + rev(published) + "。请到授权调试核对决策实际版本。",
    )
  } catch (e) {
    if (e.name === "AbortError") return
    const uncertain = !e.status || e.status >= 500 || e.status === 408
    notify(
      e.message + " · 请求 " + id + (uncertain ? " · 提交状态未知，请核对策略与历史，勿重复提交。" : ""),
      true,
    )
    if (uncertain || e.status === 409) {
      const host = failed()
      host.append(
        title("核对写入结果"),
        note("请复制草稿，刷新基线后手动合并并重新校验。"),
        el("details", "", el("summary", "", "原始基线"), code(base)),
      )
      block(host, "当前已发布文档", async () => code(await currentSet()))
      block(host, "最近版本 · 核对请求 ID " + id, async () =>
        list((await admin("ListPolicyVersions", "policy-set/versions")).versions),
      )
    }
  } finally {
    setBusy(false)
  }
}

async function policies(selected, resourcesFirst = false) {
  const base = await currentSet()
  if (selected && !base.policy_set.policies.some((p) => p.id === selected))
    throw Error("该策略已变更，请刷新矩阵")
  const initial = pretty(base.policy_set)
  const raw = area(initial, 19)
  const editor = panel(),
    review = panel(),
    forms = el("div", "stack")
  raw.setAttribute("aria-label", "策略集 JSON")
  const validate = button("校验草稿", validateDraft, "primary")
  const publish = button("确认发布", () => commit(base, checked, undefined, stop), "primary")
  let checked,
    formSet,
    draftChanged = false,
    serial = 0
  const draft = () => formSet ?? documentSet(parse(raw.value))
  const regression = regressionPanel({
    tenant,
    base,
    api,
    can,
    invalidate: () => invalidate(false),
    validate: validateDraft,
  })
  function invalidate(edited = true) {
    regression.reset()
    checked = undefined
    serial++
    if (edited) draftChanged = Boolean(formSet) || raw.value !== initial
    dirty = regression.hasSuite() || draftChanged
    publish.disabled = true
    validate.disabled = !dirty || !can("ValidatePolicySet")
    review.replaceChildren(title("变更预览"), note(dirty ? "请校验当前草稿，再确认差异。" : "未修改"))
    notify()
  }
  raw.oninput = () => invalidate()
  invalidate(false)
  function jsonMode() {
    raw.value = pretty(draft())
    formSet = undefined
    editor.replaceChildren(
      row(
        title("整集 JSON"),
        button("切换表单", () => formMode()),
      ),
      note("编辑 resources 和 policies。保留所有需要的目录与策略。"),
      raw,
    )
  }
  function split(text) {
    return text
      .split(",")
      .map((x) => x.trim())
      .filter(Boolean)
  }
  function resourceMode() {
    const set = draft()
    formSet = set
    function save(kind, after) {
      formSet = changeResource(set, kind, after)
      invalidate()
      dialog.close()
      resourceMode()
    }
    function editResource(source) {
      const id = input(source?.kind, "例如 doc")
      id.readOnly = Boolean(source)
      const actions = input(source?.actions.join(", "), "例如 read, write")
      const schemas = [
        ["资源属性", "resource_schema"],
        ["主体属性", "subject_schema"],
        ["环境属性", "env_schema"],
      ].map(([label, key]) => [label, key, area(pretty(source?.[key] ?? {}), 4)])
      show(
        title(source ? "编辑资源" : "新增资源"),
        row(field("资源类型", id), field("动作 · 逗号分隔", actions)),
        note('属性约束使用 JSON 对象，例如 {"owner":{"type":"string","required":true,"source":"managed"}}。'),
        ...schemas.map(([label, , control]) => field(label, control)),
        button(
          "保存到草稿",
          () => {
            const r = { kind: required(id, "资源类型"), actions: split(required(actions, "动作")) }
            for (const [, key, control] of schemas) {
              const schema = jsonObject(control.value)
              if (Object.keys(schema).length) r[key] = schema
            }
            save(source?.kind, r)
          },
          "primary",
        ),
      )
    }
    editor.replaceChildren(
      row(
        title("资源目录"),
        button("新增资源", () => editResource(), "primary"),
        button("整集 JSON", jsonMode),
      ),
      note("资源、动作和属性约束随策略一起发布。独立的角色规则和个人例外不会自动更新。"),
      table(
        ["资源类型", "动作", "操作"],
        set.resources,
        (r) => [
          el("details", "", el("summary", "", r.kind), code(r)),
          r.actions.join("、"),
          row(
            button("编辑", () => editResource(r)),
            button(
              "移除",
              () =>
                show(
                  title("从草稿移除 " + r.kind + "？"),
                  note("仍被策略引用时需先修改策略。"),
                  code(r),
                  button("确认移除", () => save(r.kind), "danger"),
                ),
              "deny",
            ),
          ),
        ],
        "暂无资源类型。先添加资源及动作，再编写策略。",
      ),
      row(
        button("继续编辑策略", () => switchDraft("policies")),
        button(
          "查看已发布矩阵",
          checkRoute(() => openPage("matrix")),
        ),
      ),
    )
  }
  function formMode(id) {
    const set = draft()
    formSet = set
    const pick = select(
      set.policies.map((p) => p.id),
      id ?? set.policies[0]?.id,
    )
    pick.setAttribute("aria-label", "策略 ID")
    function selectors(text) {
      return split(text).map((value) => {
        const i = value.indexOf(":")
        return i < 0 ? { kind: value, id: "" } : { kind: value.slice(0, i), id: value.slice(i + 1) }
      })
    }
    function add(copy) {
      const id = input("", "例如 read-own")
      show(
        title(copy ? "复制策略" : "新建策略"),
        field("策略 ID", id),
        note(copy ? "复制后请核对主体、资源与生效状态。" : "新策略初始为停用，填写完成后可选择启用。"),
        button(
          "加入草稿",
          () => {
            const value = required(id, "策略 ID")
            if (set.policies.some((p) => p.id === value)) throw Error("策略 ID 重复")
            set.policies.push(
              copy
                ? { ...structuredClone(copy), id: value }
                : { id: value, enabled: false, effect: "allow", subjects: [], resources: [], actions: [] },
            )
            invalidate()
            dialog.close()
            formMode(value)
          },
          "primary",
        ),
      )
    }
    function edit() {
      const p = set.policies[pick.selectedIndex]
      forms.replaceChildren()
      if (!p) return
      const fields = [
        ["名称", "name"],
        ["说明", "description"],
        ["效果", "effect", select(["allow", "deny"], p.effect)],
        ["状态", "enabled", select(["停用", "启用"], p.enabled ? "启用" : "停用")],
        ["主体 · kind:id，逗号分隔", "subjects"],
        ["资源 · kind:id，逗号分隔", "resources"],
        ["动作 · 逗号分隔", "actions"],
        ["CEL 条件", "condition", area(p.condition ?? "", 3)],
        ["优先级", "priority", input(p.priority ?? 0, "", "number")],
        ["生效时间 · RFC 3339", "valid_from"],
        ["失效时间 · RFC 3339", "expires_at"],
      ]
      for (const [label, k, node] of fields) {
        const selector = k === "subjects" || k === "resources"
        const value = Array.isArray(p[k])
          ? p[k].map((x) => (selector ? x.kind + ":" + x.id : x)).join(", ")
          : p[k]
        const control = node ?? input(value)
        if (
          (selector && p[k].some((x) => x.id.includes(",") || x.id.trim() !== x.id)) ||
          (k === "actions" && p[k].some((a) => a.includes(",")))
        ) {
          control.disabled = true
          forms.append(note(label + " 含特殊字符，请在整集 JSON 编辑。"))
        }
        control.oninput = () => {
          const v = control.value
          if (selector) p[k] = selectors(v)
          else if (k === "actions") p[k] = split(v)
          else if (k === "enabled") p[k] = control.selectedIndex === 1
          else if (k === "priority") p[k] = Number(v)
          else if (v) p[k] = v
          else delete p[k]
          invalidate()
        }
        forms.append(field(label, control))
      }
      forms.append(
        row(
          button("复制策略", () => add(p)),
          button(
            "删除策略",
            () => {
              if (confirm("从草稿移除 " + p.id + "？")) {
                set.policies.splice(pick.selectedIndex, 1)
                invalidate()
                formMode()
              }
            },
            "deny",
          ),
        ),
      )
    }
    pick.onchange = edit
    editor.replaceChildren(
      row(title("策略表单"), button("整集 JSON", jsonMode)),
      button("维护资源与动作", () => switchDraft("resources")),
      note(
        "资源目录 · " +
          (set.resources.map((r) => r.kind + " (" + r.actions.join(", ") + ")").join(" / ") || "空"),
      ),
      row(
        pick,
        button("新建策略", () => add()),
      ),
      forms,
    )
    edit()
  }
  async function validateDraft() {
    if (!can("ValidatePolicySet")) throw Error("无权校验草稿")
    const value = documentSet(structuredClone(draft()))
    const seq = ++serial
    checked = undefined
    validate.disabled = true
    publish.disabled = true
    const preview = changes(base.policy_set, value)
    review.replaceChildren(preview)
    notify("正在校验…")
    try {
      const answer = await regression.evaluate(value)
      if (seq !== serial) return
      if (answer.revision !== base.revision) throw Error("校验版本与基线不一致")
      if (answer.failed) {
        notify("场景回归未通过。请核对候选策略和测试预期。", true)
        return
      }
      checked = value
      publish.disabled = !can("ReplacePolicySet") || preview.dataset.count === "0"
      notify(
        !can("ReplacePolicySet")
          ? "校验通过。当前连接无权发布。"
          : publish.disabled
            ? "没有可发布的差异"
            : "校验通过 · " + tenant + " / " + rev(base.revision) + "。请核对变更预览。",
      )
    } catch (e) {
      if (seq !== serial) return
      if (e.status === 409) {
        review.append(el("details", "", el("summary", "", "原始基线"), code(base)))
        block(review, "最新文档 · 复制草稿后刷新合并", async () => code(await currentSet()))
      }
      throw e
    } finally {
      if (seq === serial) validate.disabled = !can("ValidatePolicySet")
    }
  }
  function stop() {
    switchDraft = undefined
    validate.disabled = publish.disabled = true
    editor.inert = true
    regression.reset()
    regression.node.inert = true
    raw.value = pretty(draft())
    review.prepend(field("本地草稿 · 复制后刷新", Object.assign(raw, { readOnly: true })))
    return review
  }
  view.append(
    note("基线 " + rev(base.revision) + " · 仅修改统一策略集。草稿保存在本页，调试使用已发布版本。"),
    el(
      "div",
      "split draft",
      editor,
      el(
        "div",
        "stack",
        row(validate, publish),
        regression.node,
        !can("ValidatePolicySet")
          ? note("当前连接仅可查看和本地编辑，无法校验与发布。")
          : !can("ReplacePolicySet")
            ? note("当前连接可校验草稿，无权发布。")
            : null,
        review,
      ),
    ),
  )
  switchDraft = (name) => {
    if (name === "resources") resourceMode()
    else formMode()
    markPage(name)
    window.scrollTo(0, 0)
  }
  if (resourcesFirst) resourceMode()
  else formMode(selected)
}

async function historyPage(before) {
  const { versions } = await admin("ListPolicyVersions", "policy-set/versions", {
    limit: 20,
    before: before ?? 0,
  })
  view.append(note("仅记录统一策略集。角色和其他授权变更也会推进租户版本。"))
  if (!versions?.length) view.append(empty("没有版本记录"))
  else
    view.append(
      dataTable(
        ["版本", "变更", "应用", "时间", "请求 ID", "操作"],
        versions.map((v) => [
          rev(v.revision),
          v.operation + (v.source_revision ? " ← " + rev(v.source_revision) : ""),
          v.actor || "—",
          time(v.created_at),
          v.request_id || "—",
          row(
            can("GetPolicyVersion") && can("GetPolicySet")
              ? button("查看差异", () => inspect(v.revision))
              : null,
            can("ListOperationLogs") && v.request_id
              ? button("关联操作", () => openPage("audit", { operations: true, request_id: v.request_id }))
              : null,
            can("ListAuditLogs")
              ? button("发布后审计", () => openPage("audit", { from: v.created_at, version: v.revision }))
              : null,
          ),
        ]),
      ),
    )
  view.append(
    row(
      before ? button("返回最新", () => openPage("history")) : null,
      versions?.length === 20
        ? button("更早版本", () => openPage("history", revision(versions.at(-1).revision)))
        : null,
      button("授权调试", () => openPage("debug")),
      can("GetPolicySet") ? button("查看当前矩阵", () => openPage("matrix")) : null,
    ),
  )
}
async function inspect(target) {
  cancel()
  const [base, release] = await Promise.all([
    currentSet(),
    admin("GetPolicyVersion", "policy-set/versions/" + revision(target)),
  ])
  if (release.version?.revision !== target || release.version.tenant_id !== tenant)
    throw Error("目标版本不一致")
  const next = documentSet(release.policy_set)
  const rollback = button(
    "回滚到 " + rev(target),
    () =>
      commit(base, next, target, () => {
        const host = panel()
        view.replaceChildren(host)
        return host
      }),
    "deny",
  )
  const blocked = !can("RollbackPolicySet") || target >= base.revision
  let expired = false
  const regression = regressionPanel({
    tenant,
    base,
    api,
    can,
    target: "回滚到 " + rev(target),
    invalidate() {
      regression.reset()
      rollback.disabled = blocked || expired || regression.hasSuite()
    },
    async validate() {
      rollback.disabled = true
      try {
        const report = await regression.evaluate(next)
        if (report) rollback.disabled = blocked || expired || report.failed > 0
      } catch (e) {
        if (e.status === 409) expired = true
        throw e
      }
    },
  })
  rollback.disabled = blocked
  show(
    title(tenant + " · " + rev(base.revision) + " → " + rev(target)),
    note("将重新发布历史策略集。角色、绑定、旧 ABAC 和托管属性保持不变。"),
    changes(base.policy_set, next),
    regression.node,
    el("details", "", el("summary", "", "目标版本原文"), code(release)),
    rollback,
  )
}

function audit(seed) {
  return auditPage({ tenant, view, admin, can, openPage, cancel, inspect }, seed)
}
