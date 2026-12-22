"""Strict-mode release traffic. Only called with disposable ImageHost instances."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import math
import threading
import time

from docker_dr import docker
from dr import CHECK, POLICY, require


def item(user):
    return dict(tenant_id="default", subject_kind="user", subject=user,
                resource_kind="doc", resource="42", action="read")


def publish(node, revision):
    def rule(effect, users):
        return dict(id=effect, enabled=True, effect=effect, actions=["read"],
                    subjects=[dict(kind="user", id=u) for u in users],
                    resources=[dict(kind="doc", id="*")])

    users = ["alice", "bob"] + (["charlie"] if revision % 2 else [])
    doc = dict(resources=[dict(kind="doc", actions=["read"])],
               policies=[rule("allow", users), rule("deny", ["bob"])])
    code, data = node.request(POLICY, dict(tenant_id="default", revision=revision, policy_set=doc), "PUT")
    require(code == 200 and json.loads(data)["data"]["revision"] == revision + 1, "publication failed")


def validate(result, revision, subject):
    allowed = subject == "alice" or (subject == "charlie" and revision % 2 == 0)
    require(result["revision"] == revision and result["typed"] is True and result["allowed"] is allowed,
            f"incorrect {subject} decision at revision {revision}")
    policy = "allow" if allowed else ("deny" if subject == "bob" else "")
    require(result.get("matched_policy_id", "") == policy, "wrong matched policy")
    return allowed


def preflight(a, b):
    for h in (a, b):
        for path in ("/healthz", "/readyz"):
            require(h.request(path)[0] == 200, path)
    code, data = a.request("/api/v1/admin/tenants/default/apps", {"name": "probe"}, "POST")
    require(code == 200, "cannot issue tenant credential")
    admin = b.key
    try:
        b.key = ""
        require(b.request(CHECK, item("alice"), "POST")[0] == 401, "missing credential accepted")
        b.key = json.loads(data)["data"]["api_key"]
        require(b.request(CHECK, dict(item("alice"), tenant_id="system"), "POST")[0] == 403,
                "cross-tenant decision accepted")
    finally:
        b.key = admin
    publish(a, 1)
    subjects = ["alice", "bob", "charlie"]
    code, data = b.request("/api/v1/authz/batch-check", {"items": list(map(item, subjects))}, "POST")
    require(code == 200, "batch failed")
    results = json.loads(data)["data"]["results"]
    require(len(results) == len(subjects), "partial batch")
    for result, subject in zip(results, subjects):
        validate(result, 2, subject)
    require(a.sql("SELECT count(*) FROM authz_audit_logs") == "3", "preflight audit mismatch")
    print("PASS preflight: readiness, credentials, tenant isolation, explicit deny, batch, required audit", flush=True)


# Keep each HTTP connection on one worker. The timer includes thread queueing.
local = threading.local()


def check(node, user, revision, sent):
    if not hasattr(local, "connections"):
        local.connections = {}
    if node.port not in local.connections:
        local.connections[node.port] = http.client.HTTPConnection("127.0.0.1", node.port, timeout=5)
    conn = local.connections[node.port]
    conn.request("POST", CHECK, json.dumps(item(user)),
                 {"Authorization": "Bearer " + node.key, "Content-Type": "application/json"})
    response = conn.getresponse()
    data = response.read()
    require(response.status == 200, f"HTTP {response.status}")
    allowed = validate(json.loads(data)["data"], revision, user)
    return (time.monotonic() - sent) * 1000, allowed


def rss_kib(output):
    # Desktop engines can use BusyBox ps, which abbreviates RSS in MiB.
    value = output.splitlines()[1].split()[1].decode().lower()
    factor = {"k": 1, "m": 1024, "g": 1024**2}.get(value[-1])
    return math.ceil(float(value[:-1]) * factor) if factor else int(value)


def checkpoint(a, b, cursor, revision, total, grants):
    row = a.sql(f"""SELECT max(id), count(*), count(*) FILTER (WHERE allowed),
        count(*) FILTER (WHERE tenant_id <> 'default' OR revision <> {revision}
          OR subject_id NOT IN ('user:alice', 'user:bob', 'user:charlie')
          OR allowed <> (subject_id='user:alice' OR (subject_id='user:charlie' AND {revision}%2=0)))
        FROM authz_audit_logs WHERE id > {cursor}""")
    high, count, allowed, wrong = map(int, row.split("|"))
    require((count, allowed, wrong) == (total, grants, 0), "audit mismatch " + row)
    rss = []
    for h in (a, b):
        code, metrics = h.request("/metrics")
        require(code == 200 and all(f"authz_audit_{name}_total 0\n".encode() in metrics
                                    for name in ("dropped", "blocked")), "audit metric failed")
        rss.append(rss_kib(docker("top", h.app, "-eo", "pid,rss")))
    require(0 < min(rss) and max(rss) <= 768 * 1024, "server RSS out of range")
    free = int(a.run("df -Pk . | tail -1").split()[3]) // 1024
    require(free >= 4096, "less than 4 GiB free on test filesystem")
    return high, rss, free


def next_tick(previous, interval, now):
    # Anchor to the schedule so timer coalescing cannot compound across a window.
    # Never replay a backlog of ticks after a slow response.
    return max(previous + interval, now)


def measure(pool, a, b, revision, share, high, cursor, previous):
    start = time.monotonic()
    publish(a, revision - 1)
    # A strict reader on the opposite node must see the new grant or revocation immediately.
    latency, grants = check(b, "charlie", revision, time.monotonic())
    samples = []
    routed = 0
    workers, interval = (16, .02) if high else (8, .125)
    deadline = start + 30
    tick = time.monotonic()
    while tick < deadline and time.monotonic() < deadline:
        sent = time.monotonic()
        jobs = []
        for i in range(workers):
            index = len(samples) + i
            target = b if (37 * index) % 100 < share else a
            routed += target is b
            jobs.append(pool.submit(check, target, ("alice", "bob", "charlie")[index % 3], revision, sent))
        for job in jobs:
            elapsed, allowed = job.result()
            samples.append(elapsed)
            grants += allowed
        tick = next_tick(tick, interval, time.monotonic())
        time.sleep(max(0, min(deadline, tick) - time.monotonic()))
    loaded = time.monotonic()
    require(samples and loaded >= deadline, "incomplete measurement")
    cursor, rss, free = checkpoint(a, b, cursor, revision, len(samples) + 1, grants)
    end = time.time()
    # Count all wall-clock gaps, including sleep and audit reconciliation.
    duration = max(time.monotonic() - start, end - previous)
    p99 = sorted(samples)[math.ceil(len(samples) * .99) - 1]
    rps = len(samples) / duration
    ok = rps >= (650 if high else 48) and p99 <= (250 if high else 500)
    print(json.dumps(dict(window=revision-2, end=end, seconds=duration, revision=revision,
                          checkpoint_ms=(time.monotonic()-loaded)*1000,
                          percent=share, routed=routed, requests=len(samples), high=high, ok=ok,
                          p99_ms=p99, rps=rps, probe_ms=latency, audit_id=cursor,
                          rss_kib=rss, free_mib=free)), flush=True)
    return cursor, ok, end


def exercise(a, b, mode):
    for h in (a, b):
        h.stage()
    free = int(a.run("df -Pk . | tail -1").split()[3]) // 1024
    require(free >= (8192 if mode == "soak" and not a.memory else 4096),
            "insufficient space for release test")
    a.database(a, b)
    for h in (a, b):
        h.start(a, b, None, init=h is a)
    require(a.sql("SHOW fsync; SHOW full_page_writes; SHOW synchronous_commit;").splitlines()
            == ["on", "on", "on"], "PostgreSQL durability settings are disabled")
    preflight(a, b)
    cursor = int(a.sql("SELECT max(id) FROM authz_audit_logs"))
    plan = [(50, False)] * 2880 if mode == "soak" else [
        (0, False), (5, False), (25, False), (50, False), (100, False), (100, True), (0, False)]
    previous = time.time()
    print("load", mode, "strict required", "start", previous, flush=True)
    misses = 0
    with ThreadPoolExecutor(max_workers=16) as pool:
        for revision, (share, high) in enumerate(plan, 3):
            cursor, ok, previous = measure(pool, a, b, revision, share, high, cursor, previous)
            if not ok:
                require(mode == "soak", "failed SLO, stopped ramp")
                misses += 1
    require(not misses, f"{misses} windows outside SLO")
