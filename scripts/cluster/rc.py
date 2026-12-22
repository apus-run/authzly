"""Exercise a pinned release in disposable Docker containers, never a live tenant."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import signal
import sys

from docker_dr import DockerHost, docker, redis_tools
from dr import HMAC, HTTP, PASSWORD, PG, REDIS, RUN, drill, require, wait

COMMIT = "2ef29c4e1b40a1e8985e10bf6d5ac375a2028b16"
OCI = "authzly@sha256:9e835d25836aa70e2d515f01b497e66b1a593d278e76f0edf5d17860d000afd6"
GHCR = "ghcr.io/apus-run/authzly@sha256:780b1b06e0554820b1773a3140328ef5acebd0775f8cac9caa94089dbcbeacd8"
CONFIG = "/etc/authzly"


def verify_image(image):
    template = Path("configs/production.example.yaml").read_bytes()
    require(hashlib.sha256(template).hexdigest() == "51242afa5e1d23400d3557b51434614ec03e7735f9abdd243ab4bf58f885c4d7",
            "expected the RC production example, never a live configuration")
    info = json.loads(docker("image", "inspect", image))[0]
    require(info["Config"]["User"] == "65532:65532", "unexpected image user")
    require(info["Config"]["Labels"]["org.opencontainers.image.revision"] == COMMIT, "wrong build")
    actual = docker("run", "--rm", "--pull=never", "--network", "none",
                    "--read-only", image, "--version").decode().strip()
    require(actual == f"authzly v1.0.0-rc.1 ({COMMIT})", "wrong version")
    print(RUN, image, info["Architecture"], actual, flush=True)


class ImageHost(DockerHost):
    app = None

    def __init__(self, cleanup, redis, image, memory):
        super().__init__(cleanup, redis, memory, ("--volume", CONFIG))
        self.image = image
        info = json.loads(docker("inspect", self.container))[0]
        self.config = next(v["Name"] for v in info["Mounts"] if v["Destination"] == CONFIG)
        self.uid = self.run("id -u")
        docker("exec", "-u", "0", self.container, "chown", self.uid, CONFIG)
        cleanup.callback(self.stop_app)

    def install(self):
        # Binaries and migrations come from the image, never the workspace.
        pass

    def launch(self, cmd, *args):
        bootstrap = cmd == "bootstrap-admin"
        options = ["-d", "--log-opt", "max-size=2m", "--log-opt", "max-file=2"] if cmd == "authzly" else ["--rm"]
        if bootstrap:
            options.extend(["--user", self.uid])
        return docker("run", "--pull=never", "--network", "container:" + self.container,
                      "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                      "-v", f"{self.config}:{CONFIG}:" + ("rw" if bootstrap else "ro"),
                      *options, "--entrypoint", "/bin/" + cmd, self.image, *args).decode().strip()

    def start(self, primary, peer, broker, init=False):
        writer = f"postgres://postgres:{PASSWORD}@{primary.ip}:{PG}"
        hosts = writer + (f",{peer.ip}:{PG}" if broker else "")
        dsn = hosts + "/postgres?sslmode=disable&target_session_attrs=read-write&connect_timeout=2"
        config = Path("configs/production.example.yaml").read_text()
        config = config.replace('addr: ":8080"', f'addr: "{self.ip}:{HTTP}"')
        config = config.replace('dsn: ""', f'dsn: "{dsn}"').replace("keys: {}", f'keys: {{k1: "{HMAC}"}}')
        if broker:
            config = config.replace("mode: strict", "mode: event_driven\n  fallback_interval_ms: 1500")
            config += f'\nredis: {{addr: "{broker.ip}:{REDIS}", password: "{PASSWORD}", channel: "{RUN}"}}\n'
        self.put(CONFIG + "/config.yaml", config.encode())
        self.run(f"mkdir -p {CONFIG}/default; cp tests.json {CONFIG}/default/; "
                 f"chmod 755 {CONFIG}/default; chmod 644 {CONFIG}/config.yaml {CONFIG}/default/tests.json")
        if init:
            self.put(CONFIG + "/migration.yaml", f'db: {{dsn: "{writer}/postgres?sslmode=disable"}}\n'.encode())
            self.run(f"chmod 644 {CONFIG}/migration.yaml")
            self.launch("migrate", "-c", CONFIG + "/migration.yaml", "up")
            require(self.sql("SELECT version,dirty FROM schema_migrations") == "20261220000005|f", "wrong schema")
            self.launch("bootstrap-admin", CONFIG + "/config.yaml", CONFIG + "/admin.key")
            self.key = self.run(f"cat {CONFIG}/admin.key; rm {CONFIG}/admin.key {CONFIG}/migration.yaml")
        else:
            self.key = primary.key
        self.app = self.launch("authzly", "-c", CONFIG + "/config.yaml")
        wait(lambda: self.request("/readyz")[0] == 200, "image readiness")
        self.subscription(int(broker is not None))

    def stop_app(self):
        if self.app:
            docker("stop", "-t", "30", self.app)
            docker("rm", "-v", self.app)
            self.app = None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("dr", "canary", "soak"))
    parser.add_argument("--source", choices=("oci", "ghcr"), default="oci")
    parser.add_argument("--storage", choices=("volume", "tmpfs"), default="tmpfs")
    args = parser.parse_args()
    image = GHCR if args.source == "ghcr" else OCI
    verify_image(image)
    redis = redis_tools()
    with ExitStack() as cleanup:
        network = docker("network", "create", RUN).decode().strip()
        cleanup.callback(docker, "network", "rm", network)
        memory = args.mode != "dr" and args.storage == "tmpfs"
        a, b = [ImageHost(cleanup, redis, image, memory) for _ in range(2)]
        if args.mode == "dr":
            require(a.volume and b.volume and a.volume != b.volume, "separate disk volumes expected")
            drill(a, b, 15000)
        else:
            from rc_load import exercise
            exercise(a, b, args.mode)
    print("PASS", args.mode, flush=True)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    main()
