// This opt-in test is launched by scripts/cluster/console_test.go against a new
// local cluster. Go builds and the embedded console do not depend on Node.js.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { createRequire } from "node:module"
import { setTimeout as delay } from "node:timers/promises"
const { chromium } = createRequire(import.meta.url)("playwright-core")
const [server, peer] = process.argv.slice(2)
for (const url of [server, peer]) assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/)
const credential = readFileSync(0, "utf8").trim()
assert.ok(credential)
const browser = await chromium.launch({ channel: "chrome", headless: true })
const page = await browser.newPage({ viewport: { width: 1360, height: 870 } })
const errors = []
page.on("pageerror", (e) => {
  console.log("JS ERROR", e.message)
  errors.push(e.message)
})
page.on("dialog", (d) => d.accept())
page.setDefaultTimeout(8000)
const click = async (name, where = page.locator("#view")) =>
  where.getByRole("button", { name, exact: true }).click()
const modal = (name) => click(name, page.locator("dialog"))
const nav = async (name) => click(name, page.locator("nav"))
const label = (name, where = page) => where.getByLabel(name, { exact: true })
const fill = (name, value, where = page) => label(name, where).fill(value)
const set = (name, value, where = page) =>
  where.getByRole("combobox", { name, exact: true }).selectOption(value)
const msg = async (text) => page.locator("#status").filter({ hasText: text }).waitFor()
const dialog = page.locator("dialog")
const data = async (path) => {
  const res = await page.request.get(server + "/api/v1/admin/" + path + "?tenant_id=default", {
    headers: { Authorization: "Bearer " + credential },
  })
  assert.equal(res.status(), 200)
  return (await res.json()).data
}
async function login() {
  await page.goto(server + "/console/")
  const fragment = page.waitForResponse(server + "/console/views/overview")
  await page.locator("[name=tenant]").fill("default")
  await page.locator("#credential").fill(credential)
  await page.locator("#login button").click()
  const response = await fragment
  const headers = await response.request().allHeaders()
  assert.equal(response.status(), 200)
  assert.equal(headers["hx-request"], "true")
  assert.equal(headers.authorization, undefined)
  assert.equal(headers["x-tenant-id"], undefined)
  const config = await page.evaluate(() => ({
    historyEnabled: window.htmx.config.historyEnabled,
    allowEval: window.htmx.config.allowEval,
    allowScriptTags: window.htmx.config.allowScriptTags,
    selfRequestsOnly: window.htmx.config.selfRequestsOnly,
  }))
  assert.deepEqual(config, { historyEnabled: false, allowEval: false, allowScriptTags: false, selfRequestsOnly: true })
  await page.locator("#view").getByText("查找主体", { exact: true }).waitFor()
}

async function navigationRace() {
  const url = server + "/console/views/roles"
  await page.route(url, async (route) => {
    await delay(300)
    await route.continue().catch(() => {})
  })
  const pending = page.waitForRequest(url)
  await nav("角色与继承")
  await pending
  await nav("主体授权")
  await page.locator('[data-page-frame="subjects"]').waitFor()
  await delay(350)
  assert.equal(await page.locator("#title").textContent(), "主体授权")
  await page.unroute(url)
  await nav("租户概览")
  await page.locator("#view").getByText("查找主体", { exact: true }).waitFor()
}
async function createRole(id, name) {
  await nav("角色与继承")
  await click("创建角色")
  await fill("角色编码", id, dialog)
  await fill("名称", name, dialog)
  await modal("确认创建角色")
  await msg("创建角色成功")
  await page.locator("#view").getByText("共享角色的影响范围").waitFor()
}
async function lookup(subject = "alice") {
  await nav("主体授权")
  await fill("主体类型 · 可选", "user")
  await fill("主体 ID", subject)
  await click("查询主体")
  await page
    .locator("#view h2")
    .getByText("user:" + subject, { exact: true })
    .waitFor()
}
async function grant(role = "reader") {
  await click("授予角色")
  await set("角色", role, dialog)
  await modal("确认授予角色")
  await msg("授予角色成功")
}
async function owner(newOwner, first = false) {
  await nav("托管属性")
  await set("对象", "resource")
  await fill("类型 · 可选", "doc")
  await fill("实体 ID", "42")
  await click("查询属性")
  await click(first ? "创建属性" : "编辑属性")
  await fill("属性 JSON 对象", JSON.stringify({ owner: newOwner }), dialog)
  await modal("核对属性")
  await modal(first ? "确认创建属性" : "确认替换属性")
  await msg(first ? "创建属性成功" : "替换属性成功")
}
async function check(subject, allowed, revision) {
  await nav("授权调试")
  await set("请求类型", "类型化")
  for (const [name, value] of [
    ["主体类型", "user"],
    ["主体 ID", subject],
    ["资源类型", "doc"],
    ["资源 ID", "42"],
    ["动作", "read"],
  ])
    await fill(name, value)
  await click("运行检查")
  const result = page.locator("#view h3")
  await result.waitFor()
  const decision = JSON.parse(await page.locator("#view pre").last().textContent())
  assert.equal(decision.allowed, allowed)
  if (revision) assert.equal(decision.revision, revision)
  if (!allowed) {
    const expected = subject === "alice" && revision === 4 ? "条件不成立" : "缺少角色绑定"
    assert.match(await page.locator("#view .evidence").innerText(), new RegExp(expected))
  }
  console.log(subject, decision.effect, decision.revision)
}
async function seedPolicy() {
  await nav("资源与动作")
  await click("新增资源")
  await fill("资源类型", "doc", dialog)
  await fill("动作 · 逗号分隔", "read", dialog)
  await fill("资源属性", '{"owner":{"type":"string","required":true,"source":"managed"}}', dialog)
  await modal("保存到草稿")
  await click("继续编辑策略")
  await click("新建策略")
  await fill("策略 ID", "read-own", dialog)
  await modal("加入草稿")
  await set("状态", "启用")
  await fill("主体 · kind:id，逗号分隔", "role:reader")
  await fill("资源 · kind:id，逗号分隔", "doc:*")
  await fill("动作 · 逗号分隔", "read")
  await fill("CEL 条件", "subject.id == resource.owner")
  await click("校验草稿")
  await msg("校验通过")
  await click("确认发布")
  await msg("发布成功")
}
async function reader() {
  await seedPolicy()
  const published = (await data("policy-set")).policy_set
  await createRole("reader", "读者")
  await lookup()
  await grant()
  await owner("alice", true)
  await check("alice", true, 4)
  await owner("bob")
  await check("alice", false, 4)
  await click("查看当前策略")
  assert.equal(await label("策略 ID").inputValue(), "read-own")
  assert.equal(await label("CEL 条件").inputValue(), "subject.id == resource.owner")
  await check("bob", false, 4)
  await owner("alice")
  await check("alice", true, 4)
  await click("查看主体授权")
  await click("撤销角色")
  await modal("确认撤销角色")
  await msg("撤销角色成功")
  await check("alice", false, 5)
  await click("查看主体审计")
  await page.getByRole("button", { name: "详情", exact: true }).first().waitFor()
  assert.equal(await label("主体").inputValue(), "user:alice")
  assert.deepEqual((await data("policy-set")).policy_set, published)
  await nav("决策审计")
  await page.getByRole("button", { name: "详情", exact: true }).nth(4).waitFor()
  await nav("权限矩阵")
  await click("role:reader read 允许 · 条件")
  await modal("管理角色")
  await page.getByText("查看引用策略", { exact: true }).waitFor()
  console.log("reader, audit, matrix passed")
}

async function reviewAudit() {
  await nav("决策审计")
  const allowed = page.getByRole("row").filter({ hasText: "允许" }).first()
  await click("详情", allowed)
  await modal("带入调试")
  assert.equal(await label("请求类型").inputValue(), "类型化")
  assert.equal(await label("主体 ID").inputValue(), "alice")
  assert.equal(await label("资源类型").inputValue(), "doc")
  await click("运行检查")
  await page.getByText(/历史允许 · 当前拒绝/).waitFor()
  await page
    .getByText(/缺少角色绑定/)
    .first()
    .waitFor()

  await set("请求类型", "传统 ID")
  await fill("主体 ID", "user:alice")
  await fill("资源 ID", "doc:42")
  const response = page.waitForResponse((r) => r.url().includes("/authz/check?"))
  await click("运行检查")
  const decision = await response
  assert.equal(decision.status(), 200)
  const id = decision.request().headers()["x-request-id"]
  assert.ok(id)
  const start = Date.now()
  while (!(await data("audit-logs")).logs.some((d) => d.request_id === id)) {
    if (Date.now() - start > 5000) assert.fail("missing legacy decision")
    await delay(40)
  }
  await nav("决策审计")
  await set("请求模式", "传统 ID")
  await fill("请求 ID", id)
  await click("查询")
  await click("详情")
  await modal("带入调试")
  assert.equal(await label("请求类型").inputValue(), "传统 ID")
  assert.equal(await label("主体 ID").inputValue(), "user:alice")
  assert.equal(await label("资源 ID").inputValue(), "doc:42")
  // Simulate a pre-migration node with no request_mode or raw IDs.
  await page.route(
    "**/admin/audit-logs?*",
    (route) =>
      route.fulfill({
        json: {
          code: 200,
          data: {
            logs: [
              {
                tenant_id: "default",
                subject_id: "user:alice",
                resource: "doc:42",
                action: "read",
                allowed: false,
                effect: "deny",
                reason: "default deny",
              },
            ],
          },
        },
      }),
    { times: 1 },
  )
  await nav("决策审计")
  await click("详情")
  await dialog.getByText(/旧记录未保存模式/).waitFor()
  assert.equal(await dialog.getByRole("button", { name: "带入调试" }).count(), 0)
  await modal("按类型化复查")
  await page.locator("#dialogError").filter({ hasText: "原始类型" }).waitFor()
  await fill("原始主体类型", "user", dialog)
  await fill("原始资源类型", "doc", dialog)
  await modal("按类型化复查")
  assert.equal(await label("主体 ID").inputValue(), "alice")
  await nav("决策审计")
  await click("管理操作")
  await fill("变更对象", "user:alice")
  await set("操作类型", "RevokeSubjectRole")
  await click("查询")
  await click("详情")
  const operation = JSON.parse(await dialog.locator("pre").textContent())
  assert.equal(operation.role_code, "reader")
  assert.equal(operation.tenant_id, "default")
  assert.equal(operation.revision, 5)
  assert.equal(operation.result, "success")
  assert.match(operation.actor, /^app:/)
  assert.ok(!JSON.stringify(operation).includes(credential))
  await modal("关闭")
  console.log("typed, legacy, unknown-mode review and actor-linked revocation passed")
}

const scenarios = readFileSync(new URL("../examples/policies/tests.json", import.meta.url))
async function reviewDraft() {
  const original = await data("policy-set")
  await nav("策略编辑")
  const submit = page.getByRole("button", { name: "确认发布" })
  const regression = page.locator("#view .regression")
  await regression.getByText(/未提供场景/).waitFor()
  await regression.locator("summary").click()
  await label("选择 tests.json").setInputFiles({
    name: "empty.json",
    mimeType: "application/json",
    buffer: Buffer.alloc(0),
  })
  await regression.getByText(/场景文件为空/).waitFor()
  await click("校验草稿")
  await msg("场景文件为空")
  assert.ok(await submit.isDisabled())
  assert.ok(await regression.getByRole("button", { name: "运行回归" }).isDisabled())
  await label("选择 tests.json").setInputFiles({
    name: "tests.json",
    mimeType: "application/json",
    buffer: scenarios,
  })
  await regression.getByText(/已载入场景/).waitFor()
  await click("运行回归")
  await regression.getByText(/已比较 3 项 · 无变化 · 0 项/).waitFor()
  assert.ok(await submit.isDisabled())
  const cel = await label("CEL 条件").inputValue()
  await fill("CEL 条件", "")
  await regression.getByText(/报告已过期/).waitFor()
  await click("运行回归")
  await regression.getByText(/已比较 3 项 · 1 项变化 · 1 项/).waitFor()
  const changed = regression.getByRole("row").filter({ hasText: "reader does not own" })
  assert.match(await changed.innerText(), /拒绝[\s\S]*允许[\s\S]*变化且未通过/)
  await changed.getByText("查看场景输入", { exact: true }).click()
  assert.equal(JSON.parse(await changed.locator("pre").innerText()).managed_resource.owner, "bob")
  assert.ok(await submit.isDisabled())
  await page.getByText(/移除条件/).waitFor()
  await click("分析角色绑定")
  await page.locator("#view .scope").getByText("editor → reader", { exact: true }).waitFor()
  const approved = JSON.parse(scenarios.toString())
  approved.cases[1].allow = true
  await fill("测试场景 JSON", JSON.stringify(approved))
  await click("校验草稿")
  await msg("校验通过")
  assert.ok(await submit.isEnabled())
  await fill("测试场景 JSON", scenarios.toString())
  assert.ok(await submit.isDisabled())
  await fill("CEL 条件", cel)
  // An older response must never make a different draft publishable.
  const pending = Promise.withResolvers(),
    release = Promise.withResolvers()
  await page.route(
    "**/admin/policy-set/review?*",
    async (r) => {
      const response = await r.fetch()
      pending.resolve()
      await release.promise
      await r.fulfill({ response })
    },
    { times: 1 },
  )
  await click("运行回归")
  await pending.promise
  await fill("CEL 条件", "true")
  const sent = page.waitForResponse((r) => r.url().includes("/policy-set/review?"))
  release.resolve()
  await sent
  await regression.getByText(/报告已过期/).waitFor()
  assert.ok(await submit.isDisabled())
  await page.route(
    "**/admin/policy-set/review?*",
    (r) => r.fulfill({ status: 409, json: { msg: "stale" } }),
    { times: 1 },
  )
  await click("校验草稿")
  await regression.getByText(/基线版本已变更/).waitFor()
  assert.ok(await submit.isDisabled())
  assert.deepEqual(await data("policy-set"), original)
  console.log(
    "shared CLI fixtures, changed access, stale report, version conflicts and inherited candidates passed",
  )
}

async function role(id) {
  await nav("角色与继承")
  await fill("按编码查找", id)
  await click("查看角色")
  await page.locator("#view").getByText("共享角色的影响范围").waitFor()
}
// The peer receives invalidations asynchronously. Bound convergence by time.
async function evaluate(allowed) {
  const end = Date.now() + 6000
  for (;;) {
    const result = await page.request.post(peer + "/api/v1/authz/check", {
      headers: { Authorization: "Bearer " + credential },
      data: { tenant_id: "default", subject: "user:bob", resource: "invoice", action: "view" },
    })
    assert.equal(result.status(), 200)
    const d = (await result.json()).data
    if (d.allowed === allowed) return
    if (Date.now() >= end) assert.fail("peer decision did not converge")
    await delay(50)
  }
}
// An update is accepted by PostgreSQL, but its response never reaches the
// browser. Even a second click must not create another version or retry it.
async function shortenGrant() {
  await click("调整期限")
  await fill("到期时间", "2001-01-01T00:00", dialog)
  const base = (await data("policy-set")).revision
  let writes = 0
  const countWrite = (request) => {
    if (request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/admin/subject-roles")
      writes++
  }
  page.on("request", countWrite)
  await page.route(
    "**/admin/subject-roles?*",
    async (route) => {
      const result = await route.fetch()
      assert.equal(result.status(), 200)
      await route.abort("failed")
    },
    { times: 1 },
  )
  await dialog.getByRole("button", { name: "确认调整期限" }).evaluate((button) => {
    button.click()
    button.click()
  })
  await msg("提交结果未知")
  await page.locator("#refresh").click()
  await page.locator("#view").getByText("已到期").waitFor()
  await evaluate(false)
  page.off("request", countWrite)
  assert.equal(writes, 1)
  assert.equal((await data("policy-set")).revision, base + 1)
  assert.equal((await data("subject-roles")).bindings.length, 1)
  await click("调整期限")
  const expires = new Date(Date.now() + 86400000)
  await fill(
    "到期时间",
    new Date(expires.getTime() - expires.getTimezoneOffset() * 60000).toISOString().slice(0, 16),
    dialog,
  )
  await modal("确认调整期限")
  await msg("调整期限成功")
  await click("即将到期")
  await page
    .getByRole("row")
    .filter({ hasText: "user:bob" })
    .getByText("有效期内", { exact: false })
    .waitFor()
  await click("查看授权")
  await click("调整期限")
  await fill("到期时间", "", dialog)
  await modal("确认调整期限")
  await msg("调整期限成功")
  await evaluate(true)
  console.log("renewal, expiry, lost response and duplicate submission passed")
}

async function roleFlow() {
  await createRole("editor", "编辑")
  await click("添加继承")
  await set("editor 继承以下角色的权限", "reader", dialog)
  await modal("确认添加继承")
  await msg("添加继承成功")
  await lookup("bob")
  await grant("editor")
  await reviewDraft()
  await role("reader")
  await page.getByText("查看关联主体", { exact: true }).click()
  await page.getByText("editor → reader", { exact: true }).waitFor()
  assert.match(await page.locator("#view .scope").innerText(), /直接绑定 0.+上级 1.+关联主体 1.+策略引用 1/)
  await click("添加规则")
  await fill("资源", "invoice", dialog)
  await fill("动作", "view", dialog)
  await modal("确认添加规则")
  await msg("添加规则成功")
  await evaluate(true)
  await click("添加继承")
  await set("reader 继承以下角色的权限", "editor", dialog)
  await modal("确认添加继承")
  await page.locator("#dialogError").filter({ hasText: "循环继承" }).waitFor()
  await modal("取消")
  await lookup("bob")
  await shortenGrant()
  await click("添加例外")
  await fill("资源", "invoice", dialog)
  await fill("动作", "view", dialog)
  await set("效果", "deny", dialog)
  await fill("原因", "review <svg onload=bad()>", dialog)
  await modal("确认添加例外")
  await msg("添加例外成功")
  await page.getByText("review <svg onload=bad()>", { exact: true }).waitFor()
  assert.equal(await page.locator("#view svg[onload]").count(), 0)
  await evaluate(false)
  await click("撤销例外")
  await modal("确认撤销例外")
  await msg("撤销例外成功")
  await evaluate(true)
  await role("reader")
  await click("撤销规则")
  await modal("取消")
  await evaluate(true)
  await click("撤销规则")
  await modal("确认撤销规则")
  await msg("撤销规则成功")
  await evaluate(false)
  await role("editor")
  await click("移除继承")
  await modal("确认移除继承")
  await msg("移除继承成功")
  await click("删除角色")
  await modal("确认删除角色")
  await msg("删除角色成功")
  assert.equal(((await data("subject-roles")).bindings ?? []).length, 0)
  console.log("role, inheritance, exceptions, revoke and cascade passed")
}

async function tenantFlow() {
  await nav("租户管理")
  await click("创建租户")
  await fill("租户 ID", "isolated", dialog)
  await fill("名称", "隔离验证", dialog)
  await modal("确认创建租户")
  await msg("创建租户成功")
  const t = page.getByRole("row").filter({ hasText: "isolated" })
  await click("编辑", t)
  await fill("名称", "已更新", dialog)
  await set("决策模式", "rbac_then_abac", dialog)
  await modal("确认更新租户")
  await msg("更新租户成功")
  await t.getByText("已更新").waitFor()
  await click("停用", t)
  await modal("确认停用租户")
  await msg("停用租户成功")
  await click("启用", t)
  await modal("确认启用租户")
  await msg("启用租户成功")
  await click("进入租户", t)
  await page.locator("#session").getByText("isolated").waitFor()
  await page.getByText("0 个角色", { exact: true }).waitFor()
  await nav("权限矩阵")
  await page.getByText("暂无资源类型").waitFor()
  await nav("租户管理")
  await click("进入租户", page.getByRole("row").filter({ hasText: "default" }))
  await page.locator("#session").getByText("default").waitFor()
  console.log("tenant create, switch, disable, enable, isolation passed")
}

async function appFlow() {
  await nav("应用凭证")
  await click("签发凭证")
  await fill("应用名称", "decision-client", dialog)
  await modal("确认签发凭证")
  await msg("签发凭证成功")
  const key = await label("一次性应用密钥", dialog).inputValue()
  assert.ok(key.includes("."))
  await modal("已保存，关闭")
  await page.locator("#detail").getByRole("textbox").waitFor({ state: "detached" })
  assert.equal(
    await page
      .locator("body")
      .evaluate(
        (node, k) =>
          node.innerText.includes(k) ||
          node.innerHTML.includes(k) ||
          !!Object.keys(localStorage).length ||
          !!Object.keys(sessionStorage).length ||
          location.href.includes(k),
        key,
      ),
    false,
  )
  const restricted = await browser.newPage()
  restricted.setDefaultTimeout(8000)
  restricted.on("pageerror", (e) => errors.push(e.message))
  const paths = []
  restricted.on("request", (r) => paths.push(new URL(r.url()).pathname))
  await restricted.goto(peer + "/console/")
  await restricted.locator("[name=tenant]").fill("default")
  await restricted.locator("#credential").fill(key)
  await restricted.locator("#login button").click()
  await restricted.getByText("查找主体", { exact: true }).waitFor()
  await restricted.locator("nav").getByText("主体授权").click()
  await restricted.getByLabel("主体 ID", { exact: true }).fill("user:alice")
  await restricted.getByRole("button", { name: "查询主体" }).click()
  await restricted.getByText("角色绑定 · 无权查看或服务未启用").waitFor()
  assert.equal(await restricted.getByText("授予角色").count(), 0)
  await restricted.getByRole("button", { name: "查看托管属性" }).click()
  await restricted.locator(".restricted").waitFor()
  assert.equal(
    paths.some((p) => p.includes("/admin/")),
    false,
  )
  await restricted.locator("nav").getByText("授权调试").click()
  for (const [name, v] of [
    ["主体 ID", "alice"],
    ["资源 ID", "invoice"],
    ["动作", "view"],
  ])
    await restricted.getByLabel(name, { exact: true }).fill(v)
  await restricted.getByRole("button", { name: "运行检查" }).click()
  await restricted.locator("#view h3.deny").waitFor()
  const headers = { Authorization: "Bearer " + key }
  for (const url of [
    "admin/attributes/resource/doc:42",
    "admin/subject-roles",
    "authz/control-access?tenant_id=system",
  ]) {
    const req = await restricted.request.get(peer + "/api/v1/" + url, { headers })
    assert.equal(req.status(), 403)
  }
  const res = await restricted.request.post(peer + "/api/v1/admin/subject-roles", {
    headers,
    data: { role_code: "reader", subject_id: "user:alice" },
  })
  assert.equal(res.status(), 403)
  await restricted.close()
  await click("撤销凭证", page.getByRole("row").filter({ hasText: "decision-client" }).last())
  await modal("确认撤销凭证")
  await msg("撤销凭证成功")
  const denied = await page.request.get(peer + "/api/v1/authz/control-access", {
    headers: { Authorization: "Bearer " + key },
  })
  assert.equal(denied.status(), 401)
  console.log("credential and access passed")
}

async function historyFlow() {
  await nav("版本历史")
  for (const [revision, operation] of [
    [1, "baseline"],
    [2, "publish"],
  ]) {
    const row = page.getByRole("row").filter({ hasText: operation }).last()
    await click("查看差异", row)
    if (revision === 1) {
      await dialog.getByText("场景回归", { exact: true }).click()
      await fill("测试场景 JSON", scenarios.toString(), dialog)
      await modal("运行回归")
      await dialog.getByText(/3 项不符合预期/).waitFor()
      assert.ok(await dialog.getByRole("button", { name: "回滚到 r1", exact: true }).isDisabled())
      await modal("移除场景")
    }
    await modal("回滚到 r" + revision)
    await msg("回滚成功")
    const { policy_set } = await data("policy-set")
    assert.equal(policy_set.policies.length, revision - 1)
    assert.equal((await data("attributes/resource/doc:42")).attributes.attrs.owner, "alice")
    assert.equal((await data("roles")).roles.length, 1)
  }
  await click("发布后审计", page.getByRole("row").filter({ hasText: "publish" }).first())
  await page
    .locator("#view")
    .getByText(/已带入 r2/)
    .waitFor()
  await page.getByRole("button", { name: "详情", exact: true }).first().waitFor()
  console.log("rollback, retained roles and attributes, linked history passed")
}

async function compatibility() {
  // A failed panel must stay distinct from a successful empty list.
  await page.route(
    "**/admin/subject-roles?*",
    (route) => route.fulfill({ status: 503, json: { msg: "temporary test error" } }),
    { times: 1 },
  )
  await lookup()
  await page.getByText(/角色绑定读取失败/).waitFor()
  assert.equal(await page.getByText("暂无角色绑定").count(), 0)
  await fill("主体 ID", "someone-else")
  assert.equal(await page.getByText("授予角色").count(), 0)
  await label("主体 ID").press("Enter")
  await page.getByText("暂无角色绑定").waitFor()
  await click("授予角色")
  const grantDialog = page.locator("dialog[open]")
  await grantDialog.getByRole("button", { name: "确认授予角色", exact: true }).waitFor()
  await page.keyboard.press("Escape")
  await grantDialog.waitFor({ state: "detached" })
  // A mixed-version rollout permits existing reads and cannot enable writes.
  await page.route(
    "**/authz/control-access?*",
    (route) => route.fulfill({ status: 404, body: "Not Found" }),
    { times: 1 },
  )
  await page.locator("#refresh").click()
  await page.getByText(/旧节点未提供权限查询/).waitFor()
  await page.getByText("暂无角色绑定").waitFor()
  assert.equal(await page.getByText("授予角色").count(), 0)
  await nav("策略编辑")
  assert.ok(await page.getByRole("button", { name: "校验草稿" }).isDisabled())
  assert.ok(await page.getByRole("button", { name: "确认发布" }).isDisabled())
  await page.locator("#refresh").click()
  await page.getByRole("button", { name: "新建策略" }).waitFor()
  await nav("资源与动作")
  await click("移除")
  await modal("确认移除")
  await page.locator("#dialogError").filter({ hasText: "read-own" }).waitFor()
  await page.keyboard.press("Escape")
  await page.setViewportSize({ width: 360, height: 790 })
  for (const [view, text] of [
    ["audit", "详情"],
    ["history", "查看差异"],
    ["tenants", "编辑"],
  ]) {
    await page.locator("#compactNav select").selectOption(view)
    const button = page.locator("#view").getByRole("button", { name: text, exact: true }).first()
    await button.waitFor()
    const box = await button.boundingBox()
    assert.ok(box.x >= 0 && box.x + box.width <= 360)
    assert.equal(await page.locator("body").evaluate((node) => node.scrollWidth > innerWidth), false)
    assert.doesNotMatch(await page.locator("#view").innerText(), /^(null|undefined)$/m)
  }
  console.log("unavailable endpoint, cleared targets, legacy node, references and narrow viewport passed")
}

try {
  await login()
  await navigationRace()
  await reader()
  await reviewAudit()
  await roleFlow()
  await tenantFlow()
  await appFlow()
  await historyFlow()
  await compatibility()
  assert.deepEqual(errors, [])
} finally {
  await browser.close()
}
