"""Benchmark local checkouts without writing to either reference repository."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent
root = here.parents[1]
refs = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else root.parent / "dengming-go"
projects = {
    "authz": refs / "authz-master/backend",
    "permission": refs / "permission-platform-master",
    "authzly": root,
}
with tempfile.TemporaryDirectory() as tmp:
    overlay = Path(tmp) / "overlay.json"
    for name, repo in projects.items():
        print(f"--- {name} ---", flush=True)
        files = {
            str(repo / "internal" / f"m104_{src}_test.go"):
            str(here / "testdata" / f"{src}_test.go")
            for src in ("common", name)
        }
        overlay.write_text(json.dumps({"Replace": files}))
        mode = "vendor" if (repo / "vendor").is_dir() else "readonly"
        subprocess.run(
            ["go", "test", f"-mod={mode}", f"-overlay={overlay}", "-run=^$",
             "-bench=^BenchmarkGrants$", "-benchmem", "-cpu=1", "-count=6",
             "-benchtime=250ms", "./internal"],
            cwd=repo, env=dict(os.environ, GOWORK="off"), check=True,
        )
