const $ = (s) => document.querySelector(s)
const dialog = $("dialog")
const pretty = (x) => JSON.stringify(x, null, 2)
const time = (t) => (t ? new Date(t).toLocaleString("zh-CN", { hour12: false }) : "—")
const rev = (r) => (r ? "r" + r : "版本未知")
// All dynamic values are text nodes, including policy, CEL and trace content.
function el(tag, cls, ...children) {
  const node = document.createElement(tag)
  const component = {
    button: "btn",
    input: "input",
    textarea: "textarea",
    select: "select",
    label: "label",
    table: "table",
  }[tag]
  if (component || cls) node.className = [component, cls].filter(Boolean).join(" ")
  node.append(...children.filter((x) => x !== undefined && x !== null))
  return node
}
const row = (...items) => el("div", "row", ...items)
const panel = (...items) => el("section", "card panel", ...items)
const note = (text) => el("p", "", text)
const code = (value) => el("pre", "", pretty(value))
const title = (text) => el("h2", "", text)
const field = (label, node) => el("label", "", label, node)
const empty = (text) => el("p", "empty", text)
function button(text, fn, cls = "") {
  const b = el("button", cls, text)
  b.type = "button"
  if (cls !== "primary") b.dataset.variant = { danger: "destructive", active: "secondary", link: "link" }[cls] ?? "outline"
  b.onclick = () => run(fn)
  return b
}
function input(value = "", placeholder = "", type = "text") {
  return Object.assign(el("input"), { value, placeholder, type, spellcheck: false })
}
function area(value, rows = 6) {
  return Object.assign(el("textarea"), { value, rows, spellcheck: false })
}
function select(values, value = values[0]) {
  const node = el("select")
  for (const v of values) node.add(new Option(v, v))
  node.value = value
  return node
}
function dataTable(head, rows, isMatrix = false) {
  const table = el(
    "table",
    "",
    el("thead", "", el("tr", "", ...head.map((h) => Object.assign(el("th", "", h), { scope: "col" })))),
  )
  const body = el("tbody")
  for (const cells of rows)
    body.append(
      el(
        "tr",
        "",
        ...cells.map((x, i) => {
          const td = el("td", "", x)
          td.dataset.action = head[i]
          return td
        }),
      ),
    )
  table.append(body)
  return el("div", isMatrix ? "table-container scroll matrix" : "table-container scroll", table)
}
function show(...nodes) {
  $("#detail").replaceChildren(...nodes.filter((x) => x != null))
  $("#dialogError").textContent = ""
  if (!dialog.open) dialog.showModal()
  $("#dialog-surface").scrollTop = 0
  const heading = $("#detail h2")
  if (heading) {
    heading.tabIndex = -1
    heading.focus({ preventScroll: true })
  }
}
function notify(text = "", error = false) {
  const status = $("#status")
  status.className = error ? "alert error" : "alert"
  if (error) status.dataset.variant = "destructive"
  else delete status.dataset.variant
  status.textContent = text
}
async function run(fn) {
  try {
    await fn()
  } catch (e) {
    if (e.name === "AbortError") return
    if (!dialog.open) return notify(e.message, true)
    const error = $("#dialogError")
    error.textContent = e.message
    error.scrollIntoView({ block: "nearest" })
  }
}

dialog.addEventListener("close", () => {
  if (dialog.open) return
  $("#detail").replaceChildren()
  $("#dialogError").textContent = ""
})

function required(control, label) {
  if (!control.value.trim()) {
    control.focus()
    throw Error("请填写" + label)
  }
  return control.value.trim()
}

// Page the DOM, even when an older server returns a tenant-wide collection.
function table(head, items, render, message, size = 25) {
  if (!items.length) return empty(message)
  const host = el("div", "stack collection")
  function draw(offset) {
    host.replaceChildren(dataTable(head, items.slice(offset, offset + size).map(render)))
    if (items.length <= size) return
    const prev = button("上一页", () => draw(offset - size))
    const next = button("下一页", () => draw(offset + size))
    prev.disabled = !offset
    next.disabled = offset + size >= items.length
    host.append(
      row(offset + 1 + "–" + Math.min(offset + size, items.length) + " / " + items.length, prev, next),
    )
  }
  draw(0)
  return host
}

export {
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
}
