import {
  entityKey,
  expiring,
  jsonObject,
  records,
  roleImpact,
  rolePath,
  segment,
  validity,
  windowState,
} from "./model.js"
import {
  $,
  area,
  button,
  code,
  el,
  empty,
  field,
  input,
  note,
  panel,
  pretty,
  required,
  row,
  run,
  select,
  show,
  table,
  time,
  title,
} from "./ui.js"

const dialog = $("dialog")
const unavailable = (label) => el("p", "restricted", label + " · 无权查看或服务未启用")
const heading = (label, ...actions) => el("div", "row heading", title(label), ...actions)
const effect = (rule) => el("b", rule.effect, rule.effect === "allow" ? "允许" : "拒绝")
const choices = (entries, value) => {
  const control = el("select")
  for (const [id, text] of entries) control.add(new Option(text, id))
  if (value !== undefined) control.value = value
  return control
}

function schedule(rule = {}) {
  const from = dateField(rule.valid_from),
    to = dateField(rule.expires_at)
  return {
    fields: el(
      "div",
      "stack",
      row(field("生效时间", from), field("到期时间", to)),
      note("按本地时间填写，到期即失效。留空表示立即生效或长期有效。"),
    ),
    value: () => validity(dateValue(from), dateValue(to)),
  }
}

// Browsers expose an incomplete datetime as an empty value. It must never
// silently turn an intended expiry into an unlimited grant.
function dateValue(control) {
  if (!control.validity.valid) {
    control.focus()
    throw Error("日期或时间不完整，请填写有效时间或清空该字段")
  }
  return control.value
}

function dateField(value) {
  const control = input("", "", "datetime-local")
  control.step = "any"
  if (value) {
    const d = new Date(value)
    control.value = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, -1)
  }
  return control
}

function period(rule) {
  return el(
    "div",
    "cell",
    windowState(rule),
    rule.valid_from || rule.expires_at
      ? el(
          "small",
          "",
          (rule.valid_from ? time(rule.valid_from) : "立即") +
            " 至 " +
            (rule.expires_at ? time(rule.expires_at) : "长期"),
        )
      : null,
  )
}

function permissionFields(rule = {}) {
  const resource = input(rule.resource, "例如 doc:42 或 *")
  const action = input(rule.action, "例如 read")
  const result = choices(
    [
      ["allow", "允许"],
      ["deny", "拒绝"],
    ],
    rule.effect,
  )
  if (rule.effect) resource.disabled = action.disabled = result.disabled = true
  return {
    fields: el(
      "div",
      "stack",
      row(field("资源", resource), field("动作", action), field("效果", result)),
      note("资源与动作按完整值匹配。单独的 * 代表全部，不支持前缀匹配。"),
    ),
    value: () => ({
      resource: required(resource, "资源"),
      action: required(action, "动作"),
      effect: result.value,
    }),
  }
}

function searchTable(rows, placeholder, filter, render) {
  const search = input("", placeholder, "search")
  search.setAttribute("aria-label", placeholder)
  const host = el("div")
  function draw() {
    const q = search.value.trim().toLowerCase()
    host.replaceChildren(render(q ? rows.filter((item) => filter(item).toLowerCase().includes(q)) : rows))
  }
  search.oninput = draw
  draw()
  return el("div", "stack", rows.length ? search : null, host)
}

function onEnter(controls, fn) {
  for (const control of controls)
    control.onkeydown = (e) => {
      if (e.key === "Enter" && !e.isComposing) {
        e.preventDefault()
        run(fn)
      }
    }
}

export function management({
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
}) {
  const go = (text, name, arg, cls) => button(text, () => openPage(name, arg), cls)
  const action = (op, label, fn, cls) => (can(op) ? button(label, fn, cls) : null)
  const list = async (op, path, key, params) => records(await admin(op, path, params), key, tenant)
  const listRoles = () => list("ListRoles", "roles", "roles")
  const bindings = (subject_id) =>
    list("ListSubjectRoles", "subject-roles", "bindings", subject_id ? { subject_id } : {})
  const overrides = (subject_id) =>
    list("ListSubjectOverrides", "subject-overrides", "overrides", subject_id ? { subject_id } : {})

  // Independent reads cannot turn a failed or unauthorized section into a zero count.
  function section(label, op, load, ...tools) {
    const content = el("div", "stack", note("读取中…"))
    view.append(panel(heading(label, ...tools), content))
    if (op && !can(op)) return content.replaceChildren(unavailable(label))
    run(async () => {
      try {
        content.replaceChildren(await load())
      } catch (e) {
        if (e.name !== "AbortError")
          content.replaceChildren(el("p", "error", label + "读取失败 · " + e.message))
      }
    })
  }

  function edit(label, target, nodes, submit, danger = false) {
    show(
      title(label),
      el("p", "target", target),
      ...nodes,
      el(
        "div",
        "row submit",
        button("取消", () => dialog.close()),
        button("确认" + label, submit, danger ? "danger" : "primary"),
      ),
    )
  }

  function remove(label, target, op, path, body, arg, warning, impact) {
    edit(
      label,
      "租户 " + tenant + " / " + target,
      [impact, note(warning)],
      () => submitChange({ label, op, path, body, method: "DELETE", arg }),
      true,
    )
  }

  // Hide prior targets as soon as a lookup changes. A stale row must not
  // remain actionable under a different subject or resource in the search bar.
  function invalidateResults(search) {
    search.addEventListener("input", () => {
      cancel()
      while (search.nextElementSibling) search.nextElementSibling.remove()
      view.append(note("查询条件已更改，请重新查询。"))
    })
  }

  function subjectSearch(seed = {}) {
    const kind = input(seed.subject_kind, "例如 user")
    const id = input(seed.subject, "例如 alice 或 user:alice")
    const lookup = () => {
      const subject = required(id, "主体 ID")
      const subject_kind = kind.value.trim()
      entityKey(subject_kind, subject)
      openPage("subjects", { subject, subject_kind })
    }
    onEnter([kind, id], lookup)
    const form = row(
      field("主体类型 · 可选", kind),
      field("主体 ID", id),
      button("查询主体", lookup, "primary"),
    )
    form.classList.add("lookup")
    return form
  }

  function overview() {
    const who = access.auth_enabled
      ? "应用 " + access.key_id
      : access.auth_enabled === false
        ? "未启用应用认证"
        : "权限待核对"
    view.append(
      panel(
        heading("查找主体", el("small", "", who)),
        subjectSearch(),
        note("按上游提供的主体 ID 查询。已有完整键时留空类型，尚无授权的主体也可直接查询。"),
      ),
    )
    const summary = el("div", "summary-list")
    view.append(
      panel(heading("当前配置", go("权限矩阵", "matrix")), summary),
      el(
        "div",
        "row links",
        go("运行授权检查", "debug", undefined, "primary"),
        can("ListAuditLogs") ? go("查询决策审计", "audit") : null,
        can("ListPolicyVersions") ? go("查看发布历史", "history") : null,
      ),
    )
    function item(label, desc, page, op) {
      const status = el("span", "muted", can(op) ? "读取中…" : "无权查看或未启用")
      summary.append(
        el(
          "div",
          "summary-line",
          el("div", "cell", el("b", "", label), el("small", "", desc)),
          status,
          go("查看" + label, page, undefined, "link"),
        ),
      )
      return status
    }
    const role = item("角色", "直接规则与继承关系", "roles", "ListRoles")
    const res = item("资源", "类型、动作和属性约束", "resources", "GetPolicySet")
    const rules = item("策略", "已发布的统一策略集", "policies", "GetPolicySet")
    async function read(targets, fn) {
      try {
        const values = await fn()
        targets.forEach((node, i) => (node.textContent = values[i]))
      } catch (e) {
        if (e.name === "AbortError") return
        for (const target of targets) {
          target.className = "error"
          target.textContent = "读取失败 · " + e.message
        }
      }
    }
    if (can("ListRoles")) read([role], async () => [(await listRoles()).length + " 个角色"])
    if (can("GetPolicySet"))
      read([res, rules], async () => {
        const { resources, policies } = (await currentSet()).policy_set
        return [
          resources.length + " 种资源 · " + resources.reduce((n, r) => n + r.actions.length, 0) + " 个动作",
          policies.filter((p) => p.enabled).length + " / " + policies.length + " 条已启用",
        ]
      })
  }

  function subjects(seed = {}) {
    const browse = can("ListSubjectRoles") || can("ListSubjectOverrides")
    view.append(
      panel(
        subjectSearch(seed),
        row(
          note("传统 ID 可包含冒号，填写类型时使用独立 ID。"),
          browse ? go("浏览已有授权", "subjects", { browse: true }, "link") : null,
          browse ? go("即将到期", "subjects", { expiry: 7 }, "link") : null,
        ),
      ),
    )
    invalidateResults(view.lastElementChild)
    if (seed.expiry) {
      const interval = choices(
        [
          ["7", "未来 7 天"],
          ["30", "未来 30 天"],
          ["90", "未来 90 天"],
        ],
        String(seed.expiry),
      )
      interval.onchange = () => openPage("subjects", { expiry: Number(interval.value) })
      view.append(row(field("到期范围", interval), note("按到期时间排序，含尚未生效的记录。")))
      const until = Date.now()
      const expiringTable = (rows) =>
        table(
          ["主体键", "授权内容", "有效期", "操作"],
          expiring(rows, seed.expiry, until),
          (r) => [
            r.subject_id,
            r.role_code
              ? go(r.role_code, "roles", r.role_code, "link")
              : row(r.resource + " / " + r.action, effect(r)),
            period(r),
            go("查看授权", "subjects", { subject: r.subject_id }),
          ],
          "所选时段内没有到期记录",
        )
      section("即将到期的角色绑定", "ListSubjectRoles", async () => expiringTable(await bindings()))
      section("即将到期的个人例外", "ListSubjectOverrides", async () => expiringTable(await overrides()))
      return
    }
    if (seed.browse) {
      section("有角色绑定的主体", "ListSubjectRoles", async () => directory(await bindings()))
      section("有个人例外的主体", "ListSubjectOverrides", async () => directory(await overrides()))
      return
    }
    if (!seed.subject) {
      view.append(note("输入主体标识后，可核对绑定、个人例外和托管属性。主体由上游管理。"))
      return
    }
    const key = entityKey(seed.subject_kind, seed.subject)
    const self = access.key_id && tenant === "system" && key === "app:" + access.key_id
    view.append(
      heading(
        key,
        go("查看托管属性", "attributes", { ...seed, type: "subject" }),
        can("ListAuditLogs") ? go("决策审计", "audit", { subject: key }) : null,
        can("ListOperationLogs") ? go("主体变更", "audit", { operations: true, target: key }) : null,
        go("带入调试", "debug", seed, "primary"),
      ),
    )
    section(
      "角色绑定",
      "ListSubjectRoles",
      async () =>
        table(
          ["角色", "有效期", "操作"],
          await bindings(key),
          (b) => [
            go(b.role_code, "roles", b.role_code, "link"),
            period(b),
            row(
              self && b.role_code === "platform_admin"
                ? null
                : action("AssignSubjectRole", "调整期限", () => assign(seed, b)),
              self && b.role_code === "platform_admin"
                ? note("当前管理身份")
                : action(
                    "RevokeSubjectRole",
                    "撤销角色",
                    () =>
                      remove(
                        "撤销角色",
                        key + " / " + b.role_code,
                        "RevokeSubjectRole",
                        "subject-roles",
                        { tenant_id: tenant, subject_id: key, role_code: b.role_code },
                        seed,
                        "仅撤销此主体的角色绑定，保留共享策略、角色与个人例外。",
                      ),
                    "deny",
                  ),
            ),
          ],
          "暂无角色绑定",
        ),
      action("AssignSubjectRole", "授予角色", () => assign(seed), "primary"),
    )
    section(
      "个人例外",
      "ListSubjectOverrides",
      async () =>
        table(
          ["资源", "动作", "效果", "有效期", "原因", "操作"],
          await overrides(key),
          (r) => [
            r.resource,
            r.action,
            effect(r),
            period(r),
            r.reason || "—",
            row(
              go("检查", "debug", { subject: key, resource: r.resource, action: r.action }),
              action("SetSubjectOverride", "编辑", () => override(seed, r)),
              action(
                "RemoveSubjectOverride",
                "撤销例外",
                () =>
                  remove(
                    "撤销例外",
                    [key, r.resource, r.action, r.effect].join(" / "),
                    "RemoveSubjectOverride",
                    "subject-overrides",
                    {
                      tenant_id: tenant,
                      subject_id: key,
                      resource: r.resource,
                      action: r.action,
                      effect: r.effect,
                    },
                    seed,
                    "只删除指定效果的例外。移除拒绝可能恢复其他规则授予的访问。",
                  ),
                "deny",
              ),
            ),
          ],
          "暂无个人例外",
        ),
      action("SetSubjectOverride", "添加例外", () => override(seed)),
    )
    section("RBAC 静态权限", null, async () => {
      const d = await api("authz/subjects/" + segment(key) + "/permissions")
      if (d.tenant_id !== tenant || d.subject !== key) throw Error("主体或租户不匹配")
      return el(
        "div",
        "stack",
        note("含继承的角色 · " + (d.roles?.join("、") || "无") + "。这里不计算条件和实际访问结果。"),
        table(
          ["资源", "动作", "效果", "来源"],
          d.permissions ?? [],
          (r) => [r.resource, r.action, effect(r), r.source],
          "暂无静态权限",
        ),
      )
    })
  }

  function directory(data) {
    const counts = new Map()
    for (const r of data) counts.set(r.subject_id, (counts.get(r.subject_id) ?? 0) + 1)
    return searchTable(
      [...counts],
      "按主体键筛选",
      ([key]) => key,
      (rows) =>
        table(
          ["主体键", "记录数", "操作"],
          rows,
          ([key, n]) => [key, n, go("查看授权", "subjects", { subject: key })],
          "没有匹配的授权",
        ),
    )
  }

  async function assign(seed, b = {}) {
    const key = entityKey(seed.subject_kind, seed.subject)
    const self = access.key_id && tenant === "system" && key === "app:" + access.key_id
    const dates = schedule(b)
    let role = input(b.role_code, "请输入角色编码")
    if (b.role_code) role.readOnly = true
    else if (can("ListRoles")) {
      const roles = await listRoles()
      if (!roles.length)
        return show(
          title("尚未创建角色"),
          note("先在该租户创建角色，再将它授予主体。"),
          go("角色与继承", "roles"),
        )
      role = choices([["", "选择角色"], ...roles.map((r) => [r.code, r.name + " · " + r.code])])
    }
    const label = b.role_code ? "调整期限" : "授予角色"
    edit(
      label,
      "租户 " + tenant + " / " + key,
      [field("角色", role), dates.fields, note("重复授予同一角色会替换原有期限。")],
      () => {
        if (self && role.value === "platform_admin") throw Error("无法在此修改当前凭证的平台管理员绑定")
        return submitChange({
          label,
          op: "AssignSubjectRole",
          path: "subject-roles",
          method: "POST",
          arg: seed,
          body: { tenant_id: tenant, subject_id: key, role_code: required(role, "角色"), ...dates.value() },
        })
      },
    )
  }

  function override(seed, r = {}) {
    const key = entityKey(seed.subject_kind, seed.subject)
    const dates = schedule(r),
      rule = permissionFields(r),
      reason = input(r.reason, "说明例外原因")
    const label = r.effect ? "修改例外" : "添加例外"
    edit(
      label,
      "租户 " + tenant + " / " + key,
      [
        rule.fields,
        field("原因", reason),
        dates.fields,
        note("同一资源、动作和效果会覆盖原有期限与原因。允许与拒绝需分别管理。"),
      ],
      () =>
        submitChange({
          label,
          op: "SetSubjectOverride",
          path: "subject-overrides",
          method: "POST",
          arg: seed,
          body: {
            tenant_id: tenant,
            subject_id: key,
            ...rule.value(),
            reason: reason.value.trim(),
            ...dates.value(),
          },
        }),
    )
  }

  function createRole() {
    const id = input("", "例如 reader"),
      name = input("", "例如 读者"),
      description = input()
    edit(
      "创建角色",
      "租户 " + tenant,
      [row(field("角色编码", id), field("名称", name)), field("说明", description)],
      () => {
        const role = required(id, "角色编码")
        segment(role)
        return submitChange({
          label: "创建角色",
          op: "CreateRole",
          path: "roles",
          method: "POST",
          arg: role,
          body: {
            tenant_id: tenant,
            code: role,
            name: required(name, "名称"),
            description: description.value.trim(),
          },
        })
      },
    )
  }

  async function roles(role) {
    if (!role) {
      const id = input("", "输入已有角色编码")
      const open = () => openPage("roles", required(id, "角色编码"))
      onEnter([id], open)
      view.append(
        row(
          field("按编码查找", id),
          button("查看角色", open),
          action("CreateRole", "创建角色", createRole, "primary"),
        ),
      )
      section("角色目录", "ListRoles", async () =>
        searchTable(
          await listRoles(),
          "筛选编码或名称",
          (r) => r.code + " " + r.name,
          (rows) =>
            table(
              ["角色编码", "名称", "说明", "操作"],
              rows,
              (r) => [r.code, r.name, r.description || "—", go("管理角色", "roles", r.code)],
              "暂无匹配角色",
            ),
        ),
      )
      return
    }
    view.append(heading(role, go("返回角色目录", "roles"), go("直接授权矩阵", "matrix", "角色直接授权")))
    const wait = note("读取规则、继承与影响范围…")
    view.append(wait)
    const warnings = []
    async function read(label, op, fn) {
      if (!can(op)) {
        warnings.push(label + "无权查看")
        return
      }
      try {
        return await fn()
      } catch (e) {
        if (e.name === "AbortError") throw e
        warnings.push(label + "读取失败 · " + e.message)
      }
    }
    const [directory, links, assigned, rules, policies] = await Promise.all([
      read("角色目录", "ListRoles", listRoles),
      read("继承关系", "ListRoleInclusions", () =>
        list("ListRoleInclusions", "role-inclusions", "inclusions"),
      ),
      read("主体绑定", "ListSubjectRoles", () => bindings()),
      read("直接规则", "ListRolePolicies", () =>
        list("ListRolePolicies", "roles/" + segment(role) + "/policies", "policies"),
      ),
      read("统一策略", "GetPolicySet", async () => (await currentSet()).policy_set.policies),
    ])
    wait.remove()
    const found = directory?.find((r) => r.code === role)
    if (directory && !found) return view.append(empty("该角色不存在或已被删除，请刷新角色目录。"))
    if (found) view.append(note(found.name + (found.description ? " · " + found.description : "")))
    const impact = roleImpact(role, links, assigned, policies)
    const inherited = links?.filter((l) => l.parent_role_code === role)
    const scope = () => {
      const label = (n) => (n === undefined ? "未知" : String(n))
      return el(
        "div",
        "scope",
        el("b", "", "共享角色的影响范围"),
        note(
          [
            "直接绑定 " + label(impact.direct),
            "继承此角色的上级 " + label(impact.roles?.length),
            "关联主体 " + label(impact.subjects?.length),
            "策略引用 " + label(impact.references?.length),
            "直接规则 " + label(rules?.length),
            "继承自 " + label(inherited?.length) + " 个角色",
          ].join(" · "),
        ),
        note("按当前配置统计，含未生效和已过期的绑定。实际访问结果请用授权调试核验。"),
        warnings.length ? el("p", "warning", warnings.join("。")) : null,
      )
    }
    const builtin = tenant === "system" && role === "platform_admin"
    const path = () => "roles/" + segment(role)
    const details = panel(scope())
    if (impact.references?.length)
      details.append(
        el(
          "details",
          "",
          el("summary", "", "查看引用策略"),
          table(["策略 ID", "操作"], impact.references, (id) => [id, go("查看策略", "policies", id)], ""),
        ),
      )
    if (assigned) {
      const candidates = assigned.filter((b) => impact.paths.has(b.role_code))
      details.append(
        el(
          "details",
          "",
          el("summary", "", links ? "查看关联主体" : "查看直接绑定"),
          searchTable(
            candidates,
            "按主体或绑定角色筛选",
            (b) => b.subject_id + " " + b.role_code,
            (rows) =>
              table(
                ["主体键", "绑定来源", "有效期", "操作"],
                rows,
                (b) => [
                  b.subject_id,
                  el(
                    "div",
                    "cell",
                    b.role_code === role ? "直接绑定" : "角色继承",
                    el("small", "", rolePath(impact.paths, b.role_code).join(" → ")),
                  ),
                  period(b),
                  go("查看授权", "subjects", { subject: b.subject_id }),
                ],
                "没有匹配的绑定",
              ),
          ),
        ),
      )
    }
    if (impact.roles?.length)
      details.append(
        el(
          "details",
          "",
          el("summary", "", "查看上级角色"),
          table(["角色编码", "操作"], impact.roles, (id) => [id, go("查看角色", "roles", id)], ""),
        ),
      )
    view.append(details)
    const grant = () => {
      const rule = permissionFields()
      edit(
        "添加规则",
        "租户 " + tenant + " / " + role,
        [scope(), rule.fields, note("规则会影响该角色及其上级的所有关联主体。")],
        () =>
          submitChange({
            label: "添加规则",
            op: "AddRolePolicy",
            path: path() + "/policies",
            method: "POST",
            arg: role,
            body: { tenant_id: tenant, ...rule.value() },
          }),
      )
    }
    const inherit = () => {
      const options = directory?.filter((r) => r.code !== role)
      if (options && !options.length)
        return show(
          title("暂无可继承的其他角色"),
          note("请先创建被继承的角色。"),
          action("CreateRole", "创建角色", createRole),
        )
      const child = options
        ? choices([["", "选择被继承的角色"], ...options.map((r) => [r.code, r.name + " · " + r.code])])
        : input()
      edit(
        "添加继承",
        "租户 " + tenant + " / " + role,
        [
          scope(),
          field(role + " 继承以下角色的权限", child),
          note("子角色的权限将传递给当前角色。服务端会检查循环继承。"),
        ],
        () => {
          const value = required(child, "被继承的角色")
          if (value === role || impact.roles?.includes(value)) throw Error("此关系会形成循环继承")
          return submitChange({
            label: "添加继承",
            op: "AddRoleInclusion",
            path: "role-inclusions",
            method: "POST",
            arg: role,
            body: { tenant_id: tenant, parent_role_code: role, child_role_code: value },
          })
        },
      )
    }
    view.append(
      panel(
        heading("直接授权", action("AddRolePolicy", "添加规则", grant, "primary")),
        rules
          ? table(
              ["资源", "动作", "效果", "操作"],
              rules,
              (r) => [
                r.resource,
                r.action,
                effect(r),
                row(
                  go("带入调试", "debug", {
                    resource: r.resource === "*" ? "" : r.resource,
                    action: r.action === "*" ? "" : r.action,
                  }),
                  builtin && r.resource === "*" && r.action === "*" && r.effect === "allow"
                    ? note("内置规则")
                    : action(
                        "RemoveRolePolicy",
                        "撤销规则",
                        () =>
                          remove(
                            "撤销规则",
                            [role, r.resource, r.action, r.effect].join(" / "),
                            "RemoveRolePolicy",
                            path() + "/policies",
                            { tenant_id: tenant, resource: r.resource, action: r.action, effect: r.effect },
                            role,
                            "将移除此角色的直接规则。移除拒绝可能恢复访问。",
                            scope(),
                          ),
                        "deny",
                      ),
                ),
              ],
              "此角色暂无直接规则",
            )
          : note("无法读取直接授权，详见影响范围。"),
      ),
      panel(
        heading("角色继承", action("AddRoleInclusion", "添加继承", inherit)),
        links
          ? table(
              ["当前角色", "继承自", "操作"],
              inherited,
              (l) => [
                role,
                go(l.child_role_code, "roles", l.child_role_code, "link"),
                action(
                  "RemoveRoleInclusion",
                  "移除继承",
                  () =>
                    remove(
                      "移除继承",
                      role + " 继承 " + l.child_role_code,
                      "RemoveRoleInclusion",
                      "role-inclusions",
                      { tenant_id: tenant, parent_role_code: role, child_role_code: l.child_role_code },
                      role,
                      "将停止从该子角色继承权限，保留两个角色。",
                      scope(),
                    ),
                  "deny",
                ),
              ],
              "此角色尚未继承其他角色",
            )
          : note("无法读取继承关系，详见影响范围。"),
      ),
    )
    if (builtin) view.append(note("控制台保护内置平台管理员角色及其通配允许规则。"))
    else if (found && can("DeleteRole"))
      view.append(
        row(
          button(
            "删除角色",
            () =>
              remove(
                "删除角色",
                role,
                "DeleteRole",
                path(),
                undefined,
                undefined,
                "将一并删除此角色的绑定、直接规则和相关继承关系。统一策略中的选择器仍然保留。此操作无法回滚。",
                scope(),
              ),
            "deny",
          ),
        ),
      )
  }

  function attributes(seed = {}) {
    const type = choices(
      [
        ["subject", "主体"],
        ["resource", "资源"],
      ],
      seed.type,
    )
    const kind = input(seed[type.value + "_kind"], "例如 user 或 doc"),
      id = input(seed[type.value], "完整键或独立 ID")
    type.onchange = () => {
      kind.value = id.value = ""
    }
    const lookup = () => {
      const value = required(id, "实体 ID")
      const k = kind.value.trim()
      segment(entityKey(k, value))
      openPage("attributes", { type: type.value, [type.value]: value, [type.value + "_kind"]: k })
    }
    onEnter([kind, id], lookup)
    view.append(
      panel(
        row(
          field("对象", type),
          field("类型 · 可选", kind),
          field("实体 ID", id),
          button("查询属性", lookup, "primary"),
        ),
        note("按完整键查找，例如 doc:42。也可以分别填写 doc 和 42。托管属性由服务端提供。"),
      ),
    )
    invalidateResults(view.lastElementChild)
    if (!seed.type || !seed[seed.type]) {
      if (!can("GetAttributes")) view.append(unavailable("托管属性"))
      return
    }
    const key = entityKey(seed[seed.type + "_kind"], seed[seed.type])
    const path = "attributes/" + seed.type + "/" + segment(key)
    const target = (seed.type === "subject" ? "主体 " : "资源 ") + key
    const tools = [
      seed.type === "subject" ? go("查看授权", "subjects", seed) : null,
      go("带入调试", "debug", seed),
    ]
    section(
      target,
      "GetAttributes",
      async () => {
        let saved
        try {
          saved = (await admin("GetAttributes", path)).attributes
          if (
            saved?.tenant_id !== tenant ||
            saved.entity_type !== seed.type ||
            saved.entity_id !== key ||
            !saved.attrs ||
            typeof saved.attrs !== "object" ||
            Array.isArray(saved.attrs)
          )
            throw Error("属性响应与查询目标不一致或格式错误")
        } catch (e) {
          if (e.status !== 404 || e.reason !== "authz: resource not found") throw e
        }
        const editAttrs = () => {
          const attrs = area(pretty(saved?.attrs ?? {}), 9)
          const label = saved ? "替换属性" : "创建属性"
          const preview = el("div")
          const submit = button(
            "核对属性",
            () => {
              const next = jsonObject(attrs.value)
              preview.replaceChildren(
                title("确认整体替换"),
                note("未包含的旧字段会被移除，修改不会随策略回滚。"),
                el(
                  "div",
                  "split",
                  el("div", "", note("原值"), code(saved?.attrs ?? {})),
                  el("div", "", note("新值"), code(next)),
                ),
                button(
                  "确认" + label,
                  () =>
                    submitChange({
                      op: "UpsertAttributes",
                      label,
                      path,
                      method: "PUT",
                      arg: seed,
                      body: { tenant_id: tenant, attrs: next },
                    }),
                  "primary",
                ),
              )
              preview.scrollIntoView({ block: "nearest" })
            },
            "primary",
          )
          attrs.oninput = () => preview.replaceChildren()
          show(
            title(label),
            note("租户 " + tenant + " / " + target),
            field("属性 JSON 对象", attrs),
            note('例如 {"owner": "alice"}，保留原有类型和需要的字段。'),
            submit,
            preview,
          )
        }
        return el(
          "div",
          "stack",
          saved ? note("更新于 " + time(saved.updated_at)) : note("尚未创建此对象的托管属性。"),
          saved
            ? table(["属性", "值"], Object.entries(saved.attrs), ([k, v]) => [k, code(v)], "属性集为空")
            : null,
          row(
            action("UpsertAttributes", saved ? "编辑属性" : "创建属性", editAttrs, "primary"),
            saved
              ? action(
                  "DeleteAttributes",
                  "删除属性",
                  () =>
                    remove(
                      "删除属性",
                      target,
                      "DeleteAttributes",
                      path,
                      undefined,
                      seed,
                      "这会删除该对象的全部托管属性，依赖必填字段的检查可能失败。",
                      code(saved.attrs),
                    ),
                  "deny",
                )
              : null,
          ),
        )
      },
      ...tools,
    )
  }

  function tenants() {
    const modes = ["hybrid_deny_overrides", "rbac_then_abac"]
    function editTenant(current) {
      const id = input(current?.id, "例如 acme"),
        name = input(current?.name)
      id.readOnly = Boolean(current)
      const mode = select(current && !current.decision_mode ? ["", ...modes] : modes, current?.decision_mode)
      const label = current ? "更新租户" : "创建租户"
      edit(
        label,
        current ? "目标租户 " + current.id : "平台管理",
        [
          row(field("租户 ID", id), field("名称", name)),
          field("决策模式", mode),
          note(
            current
              ? "模式变更会影响整个租户。未填写的字段保留原值。"
              : "新租户默认启用，创建后可进入该租户管理授权。",
          ),
        ],
        () => {
          const target = required(id, "租户 ID")
          const value = current ? name.value.trim() : required(name, "名称")
          segment(target)
          if (!value && !mode.value) throw Error("请填写名称或选择决策模式")
          return submitChange({
            label,
            op: current ? "UpdateTenant" : "CreateTenant",
            path: current ? "tenants/" + segment(target) : "tenants",
            method: current ? "PATCH" : "POST",
            body: { ...(current ? {} : { id: target }), name: value, decision_mode: mode.value },
          })
        },
      )
    }
    function toggle(t) {
      const disable = t.status === "active"
      const label = disable ? "停用租户" : "启用租户"
      edit(
        label,
        "目标租户 " + t.id,
        [
          note(
            disable
              ? "停用后此租户的授权检查将不能放行。已配置的角色、授权和应用凭证仍然保留。"
              : "重新启用会恢复基于当前配置的授权检查。",
          ),
        ],
        () =>
          submitChange({
            label,
            op: "UpdateTenant",
            method: "PATCH",
            path: "tenants/" + segment(t.id),
            body: { status: disable ? "disabled" : "active" },
          }),
        disable,
      )
    }
    view.append(
      row(
        note("当前工作租户 " + tenant + "。进入其他租户后会重新核对管理权限。"),
        action("CreateTenant", "创建租户", () => editTenant(), "primary"),
      ),
    )
    if (!can("ListTenants") && can("UpdateTenant")) {
      view.append(row(button("更新当前租户", () => editTenant({ id: tenant }))))
    }
    section("平台租户", "ListTenants", async () =>
      searchTable(
        await list("ListTenants", "tenants", "tenants"),
        "筛选租户 ID 或名称",
        (t) => t.id + " " + t.name,
        (rows) =>
          table(
            ["租户 ID", "名称", "决策模式", "状态", "操作"],
            rows,
            (t) => [
              t.id,
              t.name,
              t.decision_mode,
              t.status === "active" ? el("b", "allow", "启用") : el("b", "deny", "停用"),
              row(
                t.id === tenant ? note("当前租户") : button("进入租户", () => switchTenant(t.id)),
                action("UpdateTenant", "编辑", () => editTenant(t)),
                t.id !== "system"
                  ? action(
                      "UpdateTenant",
                      t.status === "active" ? "停用" : "启用",
                      () => toggle(t),
                      t.status === "active" ? "deny" : "",
                    )
                  : null,
              ),
            ],
            "没有匹配的租户",
          ),
      ),
    )
  }

  function apps() {
    const path = "tenants/" + segment(tenant) + "/apps"
    function issue() {
      const name = input("", "例如 document-service"),
        rate = input(0, "", "number"),
        expires = dateField()
      rate.min = "0"
      edit(
        "签发凭证",
        "租户 " + tenant,
        [
          field("应用名称", name),
          row(field("每秒请求数", rate), field("到期时间", expires)),
          note("0 表示不限流，时间留空为长期有效。密钥只显示一次，请提前准备安全的保存位置。"),
        ],
        () => {
          const limit = Number(required(rate, "每秒请求数"))
          if (!Number.isSafeInteger(limit) || limit < 0) throw Error("限流值须为非负整数")
          const dates = validity("", dateValue(expires))
          if (dates.expires_at && Date.parse(dates.expires_at) <= Date.now())
            throw Error("到期时间应晚于当前时间")
          return submitChange({
            label: "签发凭证",
            op: "CreateApp",
            path,
            method: "POST",
            body: { name: required(name, "应用名称"), rate_limit: limit, ...dates },
            done: ({ app, api_key }) => {
              if (!app?.key_id || app.tenant_id !== tenant || !api_key?.startsWith(app.key_id + "."))
                throw Error("签发结果异常，请核对应用列表")
              const secret = area(api_key, 3)
              secret.readOnly = true
              secret.setAttribute("autocomplete", "off")
              secret.onfocus = () => secret.select()
              show(
                title("请立即保存密钥"),
                note("租户 " + tenant + " / " + app.name + " · 关闭后无法再次查看。"),
                field("一次性应用密钥", secret),
                button("已保存，关闭", () => dialog.close(), "primary"),
              )
            },
          })
        },
      )
    }
    const secure = window.isSecureContext
    view.append(note("应用凭证用于同源 API 调用。管理授权在 system 租户中按 app:密钥 ID 配置。"))
    if (!can("CreateApp") || !secure)
      view.append(
        note(!secure ? "签发密钥需要 HTTPS 或本机回环地址。" : "当前连接无签发权限或服务端未配置签发密钥。"),
      )
    section(
      "应用列表",
      "ListApps",
      async () =>
        searchTable(
          await list("ListApps", path, "apps"),
          "筛选名称或密钥 ID",
          (r) => r.name + " " + r.key_id,
          (rows) =>
            table(
              ["名称与密钥 ID", "状态", "每秒请求数", "签发时间", "到期时间", "操作"],
              rows,
              (r) => {
                const self = access.key_id === r.key_id
                const active = r.status === "active"
                const expired = r.expires_at && Date.parse(r.expires_at) <= Date.now()
                return [
                  el("div", "cell", r.name, el("small", "", r.key_id)),
                  !active ? "已撤销" : expired ? "已到期" : el("b", "allow", "有效"),
                  r.rate_limit || "不限",
                  time(r.created_at),
                  r.expires_at ? time(r.expires_at) : "长期",
                  row(
                    tenant === "system" ? go("查看授权", "subjects", { subject: "app:" + r.key_id }) : null,
                    self
                      ? note("当前凭证")
                      : active
                        ? action(
                            "RevokeApp",
                            "撤销凭证",
                            () =>
                              remove(
                                "撤销凭证",
                                r.name + " / " + r.key_id,
                                "RevokeApp",
                                path + "/" + segment(r.key_id),
                                undefined,
                                undefined,
                                "使用该密钥的请求将无法继续认证，撤销不可恢复。请先完成调用方切换。",
                              ),
                            "deny",
                          )
                        : null,
                  ),
                ]
              },
              "没有匹配的应用",
            ),
        ),
      secure ? action("CreateApp", "签发凭证", issue, "primary") : null,
    )
  }

  return { overview, subjects, roles, attributes, tenants, apps }
}
