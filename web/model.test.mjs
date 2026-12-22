import { test } from "node:test"
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import {
  auditInput,
  policyImpact,
  candidateBindings,
  rolePath,
  expiring,
  verifyReport,
  batch,
  changeResource,
  records,
  roleImpact,
  validity,
  windowState,
  segment,
  entityKey,
  jsonObject,
  cell,
  checkInput,
  diff,
  documentSet,
  grants,
  matrix,
  parse,
  revision,
  verify,
} from "./assets/model.js"

const example = parse(
  readFileSync(new URL("../examples/policies/policy.json", import.meta.url), "utf8"),
).policy_set
const [rule] = example.policies
const input = { subject_kind: "user", subject: "alice", resource_kind: "doc", resource: "42", action: "read" }

test("wildcard/exact overlap retains both effects and source selectors once", () => {
  const deny = { ...rule, id: "deny", effect: "deny", priority: -1, resources: [{ kind: "doc", id: "42" }] }
  const rows = matrix(
    [{ ...rule, actions: ["*", "read"] }, deny, { ...rule, enabled: false, id: "off" }],
    "doc",
  )
  assert.deepEqual([...rows.keys()], ["role:reader"])
  assert.deepEqual(
    cell(rows.get("role:reader"), "read").map((p) => p.id),
    ["deny", "read-own"],
  )
  assert.equal(cell(rows.get("role:reader"), "write").length, 1)
  assert.equal(matrix([rule], "other").size, 0)
})

test("legacy grant field names, wildcards and mismatched effects", () => {
  const rows = matrix(
    grants([
      { RoleCode: "r", Resource: "*", Action: "*", Effect: "allow" },
      { role_code: "r", resource: "doc", action: "read", effect: "deny" },
    ]),
    "doc",
  )
  assert.deepEqual(
    cell(rows.get("role:r"), "read").map((x) => x.effect),
    ["allow", "deny"],
  )
  assert.throws(() => grants([{ RoleCode: "r", Effect: "invalid" }]))
})

test("policy document preserves schema and rejects ambiguous edits", () => {
  const next = documentSet(structuredClone(example))
  next.policies[0].id = "new"
  assert.deepEqual(
    diff(example, next).map((x) => x.op),
    ["新增", "删除"],
  )
  next.policies[0].id = rule.id
  next.policies[0].enabled = false
  assert.equal(diff(example, next)[0].op, "修改")
  assert.deepEqual(next.resources, example.resources)
  assert.throws(() => documentSet({ ...example, policies: [rule, rule] }))
  assert.throws(() => documentSet({ ...example, extension: true }))
  assert.throws(() => documentSet({ ...example, policies: [{ ...rule, extension: true }] }))
  assert.throws(() => documentSet({ ...example, resources: null }))
})

test("object key order is irrelevant but nested values and action order are visible", () => {
  const next = structuredClone(example)
  next.policies[0].subjects = [{ id: "reader", kind: "role" }]
  next.resources[0].resource_schema.owner = { source: "managed", required: true, type: "string" }
  assert.deepEqual(diff(example, next), [])
  next.resources[0].resource_schema.owner.required = false
  assert.deepEqual(
    diff(example, next).map((x) => x.id),
    ["doc"],
  )
  const base = structuredClone(next)
  base.policies[0].actions = ["read", "write"]
  next.policies[0].actions = ["write", "read"]
  assert.deepEqual(
    diff(base, next).map((x) => x.id),
    ["read-own"],
  )
})

test("unknown or lossy revision blocks writes", () => {
  for (const r of [undefined, 0, -1, 1.2, 2 ** 53, "1"]) assert.throws(() => revision(r))
  assert.equal(revision(17), 17)
  assert.throws(() => parse('{"revision":9007199254740993}'))
})

test("tenant, kind, managed, reserved and typed input constraints", () => {
  for (const obj of [
    { tenant_id: "foreign" },
    { subject_kind: "" },
    { subject: " " },
    { resource_attrs: { owner: "bob" } },
    { subject_attrs: { roles: ["reader"] } },
    { context_attrs: { time: "yesterday" } },
    { subject_attrs: [] },
    { extra: 1 },
  ]) {
    assert.throws(() => checkInput({ ...input, ...obj }, "default", example.resources))
  }
  const attrs = { count: 0, ok: false }
  const catalog = [{ kind: "doc", resource_schema: { count: { type: "int" }, ok: { type: "bool" } } }]
  const valid = checkInput({ ...input, resource_attrs: attrs }, "default", catalog)
  assert.deepEqual(valid.resource_attrs, attrs)
  assert.equal(valid.explain, true)
  assert.throws(() => checkInput({ ...input, resource_attrs: { ok: "false" } }, "default", catalog))
  const legacy = checkInput({ subject: "user:abc", resource: "doc:42", action: "read" }, "default")
  assert.equal(legacy.subject_kind, undefined)
})

test("batch validation is atomic and maintains input order", () => {
  const items = Array.from({ length: 100 }, (_, i) => ({ ...input, subject: String(i) }))
  assert.equal(batch(items, "x")[99].subject, "99")
  assert.equal(batch([input], "x")[0].tenant_id, "x")
  for (const bad of [[], [...items, input], [input, { ...input, tenant_id: "y" }]])
    assert.throws(() => batch(bad, "x"))
})

test("old nodes, incomplete batches and expression results cannot imply authorization", () => {
  for (const bad of [
    [],
    [{ allowed: true }],
    [{ typed: true }],
    [{ typed: true, allowed: "true" }],
    [{ typed: true, matched: true }],
  ]) {
    assert.throws(() => verify([input], bad))
  }
  assert.deepEqual(verify([input], [{ typed: true, allowed: false }]), [{ typed: true, allowed: false }])
  assert.equal(verify([input], [{ typed: true, matched: false }], true)[0].matched, false)
})

test("management rows accept both wire formats without transforming nested data", () => {
  const recordsIn = [
    { SubjectID: "john:doe", RoleCode: "reader", ValidFrom: null, ExpiresAt: "2030-01-01T12:30:00Z" },
    { subject_id: "john:doe", role_code: "reader", expires_at: "2030-01-01T12:30:00Z" },
  ]
  const [a, b] = records({ bindings: recordsIn }, "bindings")
  assert.deepEqual(a, b)
  assert.equal(a.subject_id, "john:doe")
  assert.equal(
    records({ inclusions: [{ ParentRoleCode: "admin", ChildRoleCode: "editor" }] }, "inclusions")[0]
      .child_role_code,
    "editor",
  )
  assert.equal(
    records({ apps: [{ key_id: "app", name: "local", rate_limit: 0, status: "active" }] }, "apps")[0]
      .rate_limit,
    0,
  )
  assert.equal(
    records(
      { tenants: [{ ID: "t", Name: "Team", Status: "active", DecisionMode: "rbac_then_abac" }] },
      "tenants",
    )[0].id,
    "t",
  )
  assert.deepEqual(records({ roles: null }, "roles"), [])
  for (const sample of [
    {},
    { roles: 42 },
    { roles: [{ Code: "r", Name: "n", TenantID: "other" }] },
    { roles: [{}] },
  ]) {
    assert.throws(() => records(sample, "roles", "t"))
  }
  assert.throws(() =>
    records(
      { overrides: [{ subject_id: "x", resource: "doc", action: "read", effect: "unknown" }] },
      "overrides",
    ),
  )
})

test("typed IDs, opaque legacy keys and one URL segment", () => {
  assert.equal(entityKey("user", "alice:dev"), "user:alice:dev")
  assert.equal(entityKey("", "john:doe"), "john:doe")
  for (const kind of ["x:y", "../x", "_sys", "4abc"]) assert.throws(() => entityKey(kind, "alice"))
  assert.throws(() => entityKey("user", " "))
  assert.equal(segment("a?#中文"), "a%3F%23%E4%B8%AD%E6%96%87")
  assert.equal(segment("a%2Fb"), "a%252Fb")
  for (const id of ["", ".", "..", "a/b", "a\\b", "a\0b"]) assert.throws(() => segment(id))
})

test("grant periods are half-open and absent dates clear old limits", () => {
  const window = validity("2026-01-01T10:00:00+08:00", "2026-01-01T11:00:00+08:00")
  assert.equal(window.valid_from, "2026-01-01T02:00:00.000Z")
  const start = Date.parse(window.valid_from),
    end = Date.parse(window.expires_at)
  assert.equal(windowState(window, start - 1), "未生效")
  assert.equal(windowState(window, start), "有效期内")
  assert.equal(windowState(window, end), "已到期")
  assert.equal(windowState({}), "长期")
  assert.deepEqual(validity("", ""), {})
  assert.throws(() => validity(start, end - 3600000))
  assert.throws(() => validity("invalid", ""))
})

test("impact traverses parent roles once, counts candidate subjects and propagates unknowns", () => {
  const links = [
    ["ops", "reader"],
    ["staff", "reader"],
    ["admin", "ops"],
    ["admin", "staff"],
    ["reader", "admin"],
    ["reader", "guest"],
  ].map(([parent_role_code, child_role_code]) => ({ parent_role_code, child_role_code }))
  const rows = [
    ["alice", "reader"],
    ["alice", "ops"],
    ["bob", "admin"],
    ["carol", "guest"],
  ].map(([subject_id, role_code]) => ({ subject_id, role_code }))
  const result = roleImpact("reader", links, rows, example.policies)
  assert.deepEqual(result.roles, ["ops", "staff", "admin"])
  assert.deepEqual(result.subjects, ["alice", "bob"])
  assert.deepEqual(result.references, ["read-own"])
  assert.equal(result.direct, 1)
  assert.deepEqual(roleImpact("reader", undefined, rows, undefined), {
    direct: 1,
    paths: new Map([["reader", null]]),
    roles: undefined,
    subjects: undefined,
    references: undefined,
  })
  assert.deepEqual(roleImpact("reader", [], [], []), {
    direct: 0,
    paths: new Map([["reader", null]]),
    roles: [],
    subjects: [],
    references: [],
  })
  assert.equal(roleImpact("reader", links, undefined, []).direct, undefined)
})

test("resource edits preserve policies, schemas and references and do not mutate the baseline", () => {
  const [resource] = example.resources
  assert.throws(() => changeResource(example, "doc"), /read-own/)
  assert.throws(() => changeResource(example, "doc", { ...resource, actions: ["write"] }), /read-own/)
  assert.throws(() => changeResource(example, undefined, resource), /已存在/)
  assert.throws(() => changeResource(example, "doc", { ...resource, kind: "renamed" }))
  assert.throws(() => changeResource(example, "doc", { ...resource, actions: ["read", "read"] }))
  assert.throws(() => changeResource(example, "doc", { ...resource, resource_schema: [] }))
  const next = changeResource(example, "doc", { ...resource, actions: ["read", "write"] })
  assert.equal(next.resources[0].resource_schema.owner.source, "managed")
  assert.deepEqual(example.resources[0].actions, ["read"])
  assert.deepEqual(next.policies, example.policies)
  const withExtra = changeResource(next, undefined, { kind: "repo", actions: ["read"] })
  assert.deepEqual(changeResource(withExtra, "repo"), next)
})

test("attribute replacement requires an object and preserves user key names", () => {
  const raw = '{"Name":"A","nested":{"OwnerID":"B"},"__proto__":{"x":1},"flag":false}'
  assert.equal(JSON.stringify(jsonObject(raw)), raw)
  assert.equal({}.x, undefined)
  for (const text of ["[]", "null", "true", '{"amount":9007199254740993}'])
    assert.throws(() => jsonObject(text))
})

test("review keeps opaque legacy identifiers separate from typed IDs", () => {
  const old = { tenant_id: "acme", subject_id: "user:alice", resource: "doc:42:a", action: "read" }
  const legacy = {
    ...old,
    request_mode: "legacy",
    subject_raw_id: old.subject_id,
    resource_raw_id: old.resource,
  }
  const typed = {
    ...old,
    request_mode: "typed",
    subject_raw_id: "alice",
    resource_raw_id: "42:a",
    subject_kind: "user",
    resource_kind: "doc",
  }
  assert.equal(auditInput(legacy, "acme").subject, "user:alice")
  assert.equal(auditInput(legacy, "acme").resource_kind, undefined)
  assert.equal(auditInput(typed, "acme").resource, "42:a")
  assert.equal(auditInput(typed, "acme").subject_kind, "user")
  assert.throws(() => auditInput(old, "acme"), /请选择/)
  assert.throws(() => auditInput(old, "acme", { mode: "typed" }), /原始类型/)
  assert.equal(auditInput(old, "acme", { mode: "legacy" }).resource, "doc:42:a")
  const choice = { mode: "typed", subject_kind: "user", resource_kind: "doc" }
  assert.equal(auditInput(old, "acme", choice).resource, "42:a")
  assert.throws(() => auditInput(old, "acme", { ...choice, resource_kind: "other" }))
  assert.throws(() => auditInput({ ...typed, resource_raw_id: "42" }, "acme"))
  assert.throws(() => auditInput(legacy, "other"))
  assert.throws(() => auditInput({ ...old, request_mode: "other" }, "acme", choice))
})

test("candidate set includes removed selectors, schema references and inherited roles", () => {
  const next = structuredClone(example)
  next.policies[0].subjects = [
    { kind: "user", id: "bob" },
    { kind: "user", id: "*" },
  ]
  const impact = policyImpact(example, next)
  assert.deepEqual([...impact.roles], ["reader"])
  assert.deepEqual([...impact.wildcards], ["user"])
  assert.deepEqual([...impact.subjects], ["user:bob"])
  const links = [
    ["admin", "editor"],
    ["editor", "reader"],
    ["reader", "admin"],
  ].map(([parent_role_code, child_role_code]) => ({ parent_role_code, child_role_code }))
  const rows = [
    ["user:a", "admin"],
    ["user:a", "reader"],
    ["user:c", "guest"],
  ].map(([subject_id, role_code]) => ({ subject_id, role_code }))
  const found = candidateBindings(impact, links, rows)
  assert.deepEqual(rolePath(found.paths, "admin"), ["admin", "editor", "reader"])
  assert.deepEqual([...found.subjects], ["user:bob", "user:a"])
  assert.equal(found.rows.length, 2)
  next.policies = example.policies
  next.resources[0].actions.push("edit")
  assert.deepEqual([...policyImpact(example, next).roles], ["reader"])
  assert.equal(policyImpact(example, example).roles.size, 0)
  next.policies = [{ ...rule, subjects: [{ kind: "role", id: "*" }] }]
  assert.equal(candidateBindings(policyImpact(example, next), [], rows).rows.length, 3)
})

test("expiry projection excludes permanent and already expired records and sorts soonest first", () => {
  const now = Date.UTC(2030, 0, 1),
    day = 86400000
  const rows = [8, 7, -1, 0, 1, 30].map((d) => ({ expires_at: new Date(now + day * d).toISOString() }))
  const input = [...rows, {}, { expires_at: "invalid" }]
  assert.deepEqual(expiring(input, 7, now), [rows[4], rows[1]])
  assert.equal(expiring(input, 30, now).length, 4)
  assert.equal(input[0], rows[0])
})

test("scenario report is bound to the tenant, baseline and ordered fixture set", () => {
  const suite = { cases: [{ name: "read", allow: false }] }
  const report = {
    tenant_id: "t",
    revision: 2,
    evaluated_at: "2026-12-01T00:00:00Z",
    scenario_count: 1,
    failed: 1,
    changed: 1,
    results: [
      { name: "read", before: { effect: "deny" }, after: { effect: "allow" }, passed: false, changed: true },
    ],
  }
  assert.equal(verifyReport(report, "t", 2, suite), report)
  for (const patch of [
    { tenant_id: "other" },
    { revision: 3 },
    { scenario_count: 0 },
    { changed: 0 },
    { failed: 0 },
    { results: [] },
    { results: [{ ...report.results[0], name: "other" }] },
    { results: [{ ...report.results[0], passed: true }], failed: 0 },
    { results: [{ ...report.results[0], changed: false }], changed: 0 },
    { results: [{ ...report.results[0], after: { effect: "error" }, passed: true }], failed: 0 },
  ]) {
    assert.throws(() => verifyReport({ ...report, ...patch }, "t", 2, suite))
  }
})
