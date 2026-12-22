// Run with node --expose-gc web/bench.mjs. No network or DOM.
import { performance } from "node:perf_hooks"
import {
  candidateBindings,
  expiring,
  policyImpact,
  matrix,
  cell,
  roleImpact,
  records,
  documentSet,
  parse,
  diff,
} from "./assets/model.js"

function median(samples) {
  return samples.sort((a, b) => a - b)[Math.floor(samples.length / 2)].toFixed(3)
}
for (const n of [10, 10000]) {
  const payload = JSON.stringify({
    resources: [{ kind: "doc", actions: ["read", "write"] }],
    policies: Array.from({ length: n }, (_, i) => ({
      id: "p" + i,
      enabled: true,
      effect: i % 3 ? "allow" : "deny",
      subjects: [{ kind: "role", id: String(i) }],
      resources: [{ kind: "doc", id: "*" }],
      actions: [i % 2 ? "read" : "*"],
    })),
  })
  const decode = [],
    index = [],
    compare = [],
    heaps = []
  const base = parse(payload)
  for (let i = -3; i < 11; i++) {
    global.gc?.()
    const before = process.memoryUsage().heapUsed
    const start = performance.now()
    const set = documentSet(parse(payload))
    const parsed = performance.now()
    const rows = matrix(set.policies, "doc")
    for (const row of Array.from(rows.values()).slice(0, 25)) cell(row, "read")
    const ready = performance.now()
    if (rows.size !== n || diff(base, set).length) throw Error("inconsistent fixture")
    const end = performance.now()
    if (i >= 0) {
      decode.push(parsed - start)
      index.push(ready - parsed)
      compare.push(end - ready)
      heaps.push((process.memoryUsage().heapUsed - before) / 1048576)
    }
  }
  console.log({
    policies: n,
    bytes: Buffer.byteLength(payload),
    decodeMs: median(decode),
    indexAndFirstPageMs: median(index),
    compareMs: median(compare),
    heapDeltaMiB: median(heaps),
  })
}

for (const n of [100, 10000]) {
  const raw = {
    bindings: Array.from({ length: n }, (_, i) => ({ SubjectID: "user:" + i, RoleCode: "role" + i })),
  }
  const links = Array.from({ length: n - 1 }, (_, i) => ({
    parent_role_code: "role" + (i + 1),
    child_role_code: "role" + i,
  }))
  const mapping = [],
    traversal = [],
    candidates = [],
    expiry = []
  const rule = {
    id: "p",
    enabled: true,
    subjects: [{ kind: "role", id: "role0" }],
    resources: [{ kind: "doc", id: "*" }],
    actions: ["read"],
    effect: "allow",
  }
  const base = { resources: [], policies: [rule] }
  const next = { resources: [], policies: [{ ...rule, condition: "true" }] }
  const now = Date.UTC(2026, 0, 1)
  raw.bindings.forEach((b, i) => {
    if (i % 4 === 0) b.ExpiresAt = new Date(now + 86400000 * (1 + (i % 5))).toISOString()
  })
  for (let i = -3; i < 11; i++) {
    global.gc?.()
    const start = performance.now()
    const rows = records(raw, "bindings")
    const mapped = performance.now()
    const impact = roleImpact("role0", links, rows, [])
    const end = performance.now()
    const found = candidateBindings(policyImpact(base, next), links, rows)
    const expanded = performance.now()
    if (expiring(rows, 7, now).length !== n / 4 || found.subjects.size !== n)
      throw Error("inconsistent candidate projection")
    const filtered = performance.now()
    if (impact.direct !== 1 || impact.subjects.length !== n || impact.roles.length !== n - 1)
      throw Error("inconsistent role graph")
    if (i >= 0) {
      mapping.push(mapped - start)
      traversal.push(end - mapped)
      candidates.push(expanded - end)
      expiry.push(filtered - expanded)
    }
  }
  console.log({
    bindings: n,
    normalizeMs: median(mapping),
    roleImpactMs: median(traversal),
    policyCandidatesMs: median(candidates),
    expiringMs: median(expiry),
  })
}
