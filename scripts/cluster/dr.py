"""Run only against two disposable Linux hosts on a private test network."""
import base64
import http.client
import ipaddress
import json
import os
import secrets
import shlex
import socket
import statistics
import subprocess
import sys
import time

PG = 20000 + secrets.randbelow(9000)
REDIS, HTTP = PG + 1, PG + 2
PASSWORD = secrets.token_hex(24)
HMAC = base64.b64encode(secrets.token_bytes(32)).decode()
RUN = "authzly-dr-" + secrets.token_hex(10)
POLICY = "/api/v1/admin/policy-set"
CHECK = "/api/v1/authz/check"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def wait(check, name, timeout=20):
    start = time.monotonic()
    while time.monotonic() - start < timeout:
        if check():
            elapsed = time.monotonic() - start
            if elapsed <= timeout:
                return elapsed
            break
        time.sleep(0.1)
    raise RuntimeError("timeout waiting for " + name)


class Host:
    def __init__(self, ip, remote, listen):
        self.ip = ip
        self.remote = remote
        self.listen = listen
        self.cwd = ""
        self.confirmed = 0
        self.tunnel = None
        self.key = ""

    def run(self, command, data=b""):
        # No passwords, credentials or configuration appear in SSH arguments.
        script = ("set -eu; umask 077; export PATH=/usr/local/bin:$PATH; "
                  "unset ENV_CONFIG PGHOST PGPORT PGDATA PGSERVICE PGOPTIONS; "
                  + self.cwd + command)
        output = subprocess.run(self.remote + [script], input=data,
                                stdout=subprocess.PIPE, check=True, timeout=90)
        return output.stdout.decode().strip()

    def put(self, filename, content):
        self.run("cat >" + shlex.quote(filename), content)

    def stage(self):
        self.run(f"mkdir -m700 /tmp/{RUN}")
        self.cwd = f"cd /tmp/{RUN}; "
        self.install()
        self.put("password", (PASSWORD + "\n").encode())
        self.put("tests.json", json.dumps({"cases": [
            {"name": "protected reader", "subject": {"kind": "user", "id": "alice"},
             "resource": {"kind": "doc", "id": "42"}, "action": "read", "allow": True},
            {"name": "unrelated user", "subject": {"kind": "user", "id": "bob"},
             "resource": {"kind": "doc", "id": "42"}, "action": "read", "allow": False}
        ]}).encode())
        self.forward()

    def install(self):
        self.run("tar xf -", subprocess.check_output(
            ["tar", *(["--no-xattrs"] if sys.platform == "darwin" else []),
             "-cf", "-", "migrations", "-C", sys.argv[1], "server", "migrate", "bootstrap-admin"],
            env={**os.environ, "COPYFILE_DISABLE": "1"}))

    def forward(self):
        raise NotImplementedError

    def sql(self, statement):
        return self.run(f'psql -XAt -v ON_ERROR_STOP=1 -U postgres -h "$PWD" -p {PG} postgres',
                        statement.encode())

    def database(self, primary, peer):
        if self is primary:
            self.run("initdb -D pg -U postgres --no-locale -E UTF8 --auth-local=trust "
                     "--auth-host=scram-sha-256 --pwfile=password >/dev/null")
            self.run(f"echo 'host replication postgres {peer.ip}/32 scram-sha-256' >>pg/pg_hba.conf; "
                     f"echo 'host postgres postgres {self.ip}/32 scram-sha-256' >>pg/pg_hba.conf; "
                     f"echo 'host postgres postgres {peer.ip}/32 scram-sha-256' >>pg/pg_hba.conf")
        else:
            self.run(f'PGPASSWORD=$(cat password) pg_basebackup -c fast -D pg -R -h {primary.ip} '
                     f'-p {PG} -U postgres -X stream -w')
        self.run(f'pg_ctl -w -D pg -l pg.log -o "-h 127.0.0.1,{self.ip} -k $PWD -p {PG}" start')

        replica = "" if self is primary else f"replicaof {primary.ip} {REDIS}\n"
        self.put("redis.conf", (f"bind 127.0.0.1 {self.ip}\nport {REDIS}\nrequirepass {PASSWORD}\n"
                               f"masterauth {PASSWORD}\nsave \"\"\nrepl-diskless-sync-delay 0\n"
                               f"daemonize yes\npidfile /tmp/{RUN}/redis.pid\nlogfile redis.log\n"
                               + replica).encode())
        self.run("redis-server redis.conf")

    def redis(self, command):
        return self.run(f'REDISCLI_AUTH=$(cat password) redis-cli -p {REDIS} ' + command)

    def start(self, primary, peer, broker, init=False):
        self.put("config.yaml", f"""server: {{environment: production, addr: "{self.listen}:{HTTP}"}}
auth:
  enabled: true
  control_permissions: unified
  hmac: {{active_key_id: test, keys: {{test: "{HMAC}"}}}}
storage: {{driver: postgres}}
db:
  dsn: "postgres://postgres:{PASSWORD}@{primary.ip}:{PG},{peer.ip}:{PG}/postgres?sslmode=disable&target_session_attrs=read-write&connect_timeout=2"
redis: {{addr: "{broker.ip}:{REDIS}", password: "{PASSWORD}", channel: "{RUN}"}}
consistency: {{mode: event_driven, fallback_interval_ms: 1500}}
audit: {{enabled: true, mode: required}}
publication:
  required: true
  suites: [{{tenant: default, file: tests.json}}]
migrate: {{dir: migrations}}
logger: {{mode: prod, log_level: error, encoding: json}}
""".encode())
        if init:
            # Schema migration targets the chosen writer only. lib/pq cannot parse pgx multi-host URLs.
            self.put("migration.yaml", (f'db: {{dsn: "postgres://postgres:{PASSWORD}@'
                                        f'{primary.ip}:{PG}/postgres?sslmode=disable"}}\n').encode())
            self.run("./migrate -c migration.yaml up >migration.log && "
                     "./bootstrap-admin config.yaml admin.key >bootstrap.log")
            self.key = self.run("cat admin.key")
        else:
            self.key = primary.key
        addr = ipaddress.IPv4Address(self.listen).packed[::-1].hex()
        self.run("nohup ./server -c config.yaml </dev/null >server.log 2>&1 & echo $! >server.pid; "
                 "for i in $(seq 1 80); do kill -0 $(cat server.pid); "
                 f"if grep -qi '{addr}:{HTTP:04X} 00000000:0000 0A' /proc/net/tcp; then exit 0; fi; "
                 "sleep .1; done; exit 1")
        wait(lambda: self.request("/readyz")[0] == 200, "server")
        self.subscription(1)

    def request(self, path, body=None, method="GET"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=6)
        try:
            conn.request(method, path, None if body is None else json.dumps(body),
                         {"Authorization": "Bearer " + self.key, "Content-Type": "application/json"})
            r = conn.getresponse()
            return r.status, r.read()
        except (OSError, http.client.HTTPException):
            return 0, b""
        finally:
            conn.close()

    def subscription(self, n):
        wait(lambda: f"authz_policy_subscriptions {n}\n".encode() in
             self.request("/metrics")[1], "redis subscriber")

    def publish(self, rev, users, expected=200):
        rule = {"id": "read-doc", "enabled": True, "effect": "allow",
                "subjects": [{"kind": "user", "id": x} for x in users],
                "actions": ["read"], "resources": [{"kind": "doc", "id": "*"}]}
        doc = {"resources": [{"kind": "doc", "actions": ["read"]}], "policies": [rule]}
        status, data = self.request(POLICY, {"tenant_id": "default", "revision": rev,
                                            "policy_set": doc}, "PUT")
        require(status == expected, f"unexpected publication status {status}")
        if status == 200:
            require(json.loads(data)["data"]["revision"] == rev + 1, "wrong revision")

    def check(self, rev, allowed, subject="charlie"):
        status, data = self.request(CHECK, {"tenant_id": "default", "subject_kind": "user",
            "subject": subject, "resource_kind": "doc", "resource": "42", "action": "read"}, "POST")
        if rev is None:
            require(status >= 500, f"expected a server error, got {status}")
            return True
        if status != 200:
            return False
        self.confirmed += 1
        d = json.loads(data)["data"]
        require(d["revision"] <= rev and (d["revision"] != rev or d["allowed"] is allowed),
                "inconsistent decision")
        return d["revision"] == rev

    def stop_app(self):
        self.run('pid=$(cat server.pid); test "$(readlink /proc/$pid/exe)" = "$PWD/server"; '
                 'kill -INT "$pid"; for i in $(seq 1 100); do test -e /proc/$pid/exe || exit 0; '
                 'sleep .1; done; exit 1')


class SSHHost(Host):
    def __init__(self, name):
        self.ip = ipaddress.IPv4Address(os.environ[name + "_IP"])
        networks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        require(any(self.ip in ipaddress.ip_network(net) for net in networks), "use a private peer IP")
        self.ssh = ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=8"]
        if os.getenv("DR_SSH_CONFIG"):
            self.ssh += ["-F", os.environ["DR_SSH_CONFIG"]]
        self.dest = os.environ[name]
        require(not self.dest.startswith("-"), "invalid ssh alias")
        super().__init__(self.ip, self.ssh + [self.dest], "127.0.0.1")
        self.boot = self.run("test $(id -u) != 0; cat /proc/sys/kernel/random/boot_id")
        require(len(self.boot) == 36, "missing Linux boot ID")

    def forward(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.tunnel = subprocess.Popen(self.ssh + ["-oExitOnForwardFailure=yes", "-N",
            "-L", f"127.0.0.1:{self.port}:127.0.0.1:{HTTP}", self.dest])

    def close(self):
        if self.tunnel:
            self.tunnel.terminate()
            self.tunnel.wait(timeout=8)
        if self.cwd:
            self.run('for f in server.pid redis.pid; do if test -s "$f"; then '
                     'pid=$(cat "$f"); if test "$(readlink /proc/$pid/cwd || true)" = "$PWD"; '
                     'then kill -TERM "$pid"; fi; fi; done; '
                     'if test -s pg/postmaster.pid; then pg_ctl -D pg -m fast -w stop; fi; '
                     f'test "$PWD" = /tmp/{RUN}; find . -depth -mindepth 1 -delete; cd /; rmdir /tmp/{RUN}')


def synchronize(writer):
    # The standby was cloned before this primary-only configuration.
    writer.sql("ALTER SYSTEM SET synchronous_standby_names='*';")
    writer.sql("ALTER SYSTEM SET synchronous_commit='remote_apply';")
    writer.sql("SELECT pg_reload_conf();")
    wait(lambda: writer.sql("SELECT count(*) FROM pg_stat_replication WHERE sync_state='sync'") == "1",
         "synchronous replication")
    require(writer.sql("SHOW synchronous_commit") == "remote_apply", "unsafe replication mode")


def restore_redundancy(old, writer, counts, snapshot):
    # Never restart the old primary. Its isolated data directory is retained
    # until cleanup. Clone from the promoted writer into a fresh directory.
    start = time.monotonic()
    old.run("test ! -e pg/postmaster.pid; mv pg pg.fenced")
    writer.run(f"echo 'host replication postgres {old.ip}/32 scram-sha-256' >>pg/pg_hba.conf")
    writer.sql("SELECT pg_reload_conf();")
    old.database(writer, old)
    require(old.sql("SELECT pg_is_in_recovery()") == "t", "old host is writable")
    synchronize(writer)
    wait(lambda: "master_link_status:up" in old.redis("info replication"), "reverse Redis replication")
    require(writer.redis("set " + RUN + " rebuilt") == "OK", "new Redis write failed")
    wait(lambda: old.redis("get " + RUN) == "rebuilt", "new Redis marker")

    # Reopen the original multi-host DSN with a read-only first endpoint.
    old.stop_app()
    old.start(old, writer, writer)
    require(old.check(5, False), "rejoining host served a revoked grant")
    old.publish(5, ["alice", "charlie"])
    wait(lambda: writer.check(6, True), "grant after rebuild")
    writer.publish(6, ["alice"])
    revoked = wait(lambda: old.check(7, False), "revocation after rebuild", 4)
    expected = f"{old.confirmed + writer.confirmed}|6|2"
    require(writer.sql(counts) == old.sql(counts) == expected, "rebuilt audit count mismatch")
    require(writer.sql(snapshot) == old.sql(snapshot), "rebuilt audit or policy differs")
    print("Synchronous replica rebuilt, verified in %.3fs, r7 revocation %.3fs, identical rows %s"
          % (time.monotonic() - start, revoked, expected), flush=True)


def drill(a, b, max_recovery_ms):
    require(a.ip != b.ip, "distinct peer IPs required")
    for h in (a, b):
        h.stage()
        h.database(a, b)
        require(h.sql("SHOW fsync; SHOW full_page_writes; SHOW synchronous_commit;").splitlines()
                == ["on", "on", "on"], "PostgreSQL durability settings are disabled")
    wait(lambda: "master_link_status:up" in b.redis("info replication"), "Redis replica")
    synchronize(a)
    print("PostgreSQL", a.sql("SHOW server_version"), "synchronous standby and Redis replica ready", flush=True)
    a.start(a, b, a, True)
    b.start(a, b, a)
    a.publish(1, ["alice", "bob"], 400)
    a.publish(1, ["alice", "charlie"])
    wait(lambda: b.check(2, True), "initial grant")
    durations = []
    for _ in range(100):
        start = time.monotonic()
        require(b.check(2, True), "failed synchronous check")
        durations.append((time.monotonic() - start) * 1000)
    print("100 remote confirmed checks, p50 %.3f ms, p95 %.3f ms" %
          (statistics.median(durations), sorted(durations)[94]), flush=True)
    status, _ = b.request(POLICY + "/rollback",
                          {"tenant_id": "default", "revision": 2, "target_revision": 1}, "POST")
    require(status == 400, "unsafe rollback accepted")
    # The Redis marker confirms actual replication before the switch.
    require(a.redis("set " + RUN + " ok") == "OK", "Redis write failed")
    wait(lambda: b.redis("get " + RUN) == "ok", "Redis marker")
    a.redis("shutdown nosave")
    for h in (a, b):
        h.subscription(0)
    require(b.redis("replicaof no one") == "OK", "Redis promotion failed")
    require(b.redis("get " + RUN) == "ok", "Redis marker lost")
    a.publish(2, ["alice"])
    require(b.check(3, False), "missed revocation while Redis was down")
    print("Redis disconnected, first peer check saw revocation", flush=True)
    for h in (a, b):
        h.stop_app()
        h.start(a, b, b)
    require(a.check(3, True, "alice"), "expected grant")
    require(b.check(3, False), "reconnect lost revocation")
    counts = ("SELECT (SELECT count(*) FROM authz_audit_logs),(SELECT count(*) "
              "FROM authz_operation_logs WHERE result='success'),"
              "(SELECT count(*) FROM authz_operation_logs WHERE result='failure')")
    expected = a.sql(counts)
    require(expected == f"{a.confirmed + b.confirmed}|2|2", "audit count before failover: " + expected)
    snapshot = ("SELECT row_to_json(d) FROM authz_audit_logs d ORDER BY id;"
                "SELECT row_to_json(o) FROM authz_operation_logs o ORDER BY id;"
                "SELECT row_to_json(s) FROM authz_policy_state s ORDER BY tenant_id;"
                "SELECT row_to_json(v) FROM authz_policy_versions v ORDER BY tenant_id,revision;")
    rows = a.sql(snapshot)
    require(rows and b.sql(snapshot) == rows, "standby content differs at cutover")
    start = time.monotonic()
    a.run("pg_ctl -D pg -m immediate -w stop")
    for h in (a, b):
        h.check(None, False, "alice")
    b.run("pg_ctl -D pg -w promote")
    require(b.sql("SELECT pg_is_in_recovery()") == "f", "still standby")
    require(b.sql(snapshot) == rows, "confirmed audit or policy changed at failover")
    wait(lambda: a.check(3, True, "alice"), "primary reconnect")
    require(b.check(3, False), "revocation lost after promotion")
    recovery = time.monotonic() - start
    print("PostgreSQL outage rejected both probes, recovery %.3fs, identical rows decisions|success|failure %s"
          % (recovery, expected), flush=True)
    b.publish(3, ["alice", "charlie"])
    wait(lambda: a.check(4, True), "new primary grant")
    a.publish(4, ["alice"])
    elapsed = wait(lambda: b.check(5, False), "new primary revocation", 4)
    require(b.sql(counts) == f"{a.confirmed + b.confirmed}|4|2", "post-promotion audit mismatch")
    print("Post-promotion r5 revocation %.3fs, confirmed operation counts OK" % elapsed, flush=True)
    restore_redundancy(a, b, counts, snapshot)
    if max_recovery_ms is not None:
        require(recovery * 1000 <= max_recovery_ms, "recovery budget exceeded")


def recovery_budget():
    budget = os.getenv("DR_MAX_RECOVERY_MS")
    if budget is not None:
        budget = int(budget)
        require(budget > 0, "DR_MAX_RECOVERY_MS must be positive")
    return budget


if __name__ == "__main__":
    budget = recovery_budget()
    primary, standby = SSHHost("DR_PRIMARY"), SSHHost("DR_STANDBY")
    try:
        require(primary.boot != standby.boot, "two independent Linux hosts required")
        print("Linux boot IDs", primary.boot, standby.boot, flush=True)
        drill(primary, standby, budget)
    finally:
        try:
            primary.close()
        finally:
            standby.close()
