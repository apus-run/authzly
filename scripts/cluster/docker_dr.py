"""Exercise the shared failover scenario on two disposable Docker nodes."""
from contextlib import ExitStack
import ipaddress
import json
import subprocess

from dr import Host, HTTP, RUN, drill, recovery_budget, require


def docker(*args):
    return subprocess.check_output(["docker", *args], timeout=120)


class DockerHost(Host):
    def __init__(self, cleanup, redis, memory=False, mounts=()):
        self.memory = memory
        storage = ("--tmpfs", "/tmp:rw,exec,size=8g") if memory else ("--volume", "/tmp")
        container = docker("run", "--pull=never", "-d", "--init", "--user", "postgres",
                           "--network", RUN, *storage, *mounts, "-p", f"127.0.0.1::{HTTP}",
                           "postgres:16", "sleep", "infinity").decode().strip()
        self.container = container
        cleanup.callback(docker, "rm", "-fv", container)
        info = json.loads(docker("inspect", container))[0]
        network = info["NetworkSettings"]
        ip = ipaddress.IPv4Address(network["Networks"][RUN]["IPAddress"])
        super().__init__(ip, ["docker", "exec", "-i", container, "sh", "-c"], str(ip))
        self.volume = next((v["Name"] for v in info["Mounts"] if v["Destination"] == "/tmp"), None)
        ports = network["Ports"][f"{HTTP}/tcp"]
        require(len(ports) == 1 and ports[0]["HostIp"] == "127.0.0.1", "expected loopback HTTP")
        self.port = int(ports[0]["HostPort"])
        self.redis_tools = redis

    def forward(self):
        # The port is published at container creation. Only the two Redis
        # executables are needed from the matching Debian-based image.
        self.run("tar xf -", self.redis_tools)
        self.cwd += 'export PATH="$PWD:$PATH"; '
        fs = self.run("findmnt -n -o FSTYPE -T .")
        require(fs == "tmpfs" if self.memory else fs in ("btrfs", "ext4", "xfs"), "unsupported Docker volume filesystem: " + fs)
        print("Docker volume", fs, self.run("redis-server --version"), flush=True)


def redis_tools():
    return docker("run", "--rm", "--pull=never", "--network", "none", "redis:7",
                   "tar", "-cf", "-", "-C", "/usr/local/bin", "redis-server", "redis-cli")


if __name__ == "__main__":
    budget = recovery_budget()
    redis = redis_tools()
    with ExitStack() as cleanup:
        network_id = docker("network", "create", RUN).decode().strip()
        cleanup.callback(docker, "network", "rm", network_id)
        a, b = DockerHost(cleanup, redis), DockerHost(cleanup, redis)
        require(a.volume != b.volume, "expected separate Docker volumes")
        print("Docker, same host, two containers and volumes, recovery budget ms", budget, flush=True)
        drill(a, b, budget)
