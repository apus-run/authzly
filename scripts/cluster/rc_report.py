"""Recheck a full, unedited make rc-soak log. Partial and combined runs fail."""
import json
import math
from pathlib import Path
import sys

from dr import require
from rc import COMMIT, GHCR, OCI


def report(lines):
    lines = [line.strip() for line in lines if line.strip()]
    require(lines and lines[-1] == "PASS soak", "missing final PASS soak")
    runs = [line for line in lines if line.startswith("authzly-dr-")]
    require(len(runs) == 1 and runs[0].endswith(f"authzly v1.0.0-rc.1 ({COMMIT})"), "unexpected run")
    image = runs[0].split()[1]
    require(image in (OCI, GHCR), "unexpected image digest")
    starts = [float(line.split()[-1]) for line in lines if line.startswith("load soak strict required start ")]
    require(len(starts) == 1, "expected one start time")
    windows = [json.loads(line) for line in lines if line.startswith("{")]
    require(len(windows) == 2880, f"expected 2880 complete windows, got {len(windows)}")
    previous = starts[0]
    total = 0
    for number, row in enumerate(windows, 1):
        elapsed = row["end"] - previous
        count = row["requests"]
        require(row["window"] == number and row["revision"] == number + 2 and
                row["percent"] == 50 and row["high"] is False and row["ok"] is True and
                row["seconds"] >= 30 and math.isclose(elapsed, row["seconds"], abs_tol=.01) and
                math.isclose(row["rps"], count/row["seconds"]) and count/elapsed >= 48 and
                0 <= row["p99_ms"] <= 500 and abs(2*row["routed"] - count) <= 100 and
                len(row["rss_kib"]) == 2 and all(0 < r <= 768*1024 for r in row["rss_kib"]) and
                row["free_mib"] >= 4096 and row["audit_id"] == 3 + total + count + number,
                f"invalid sample or missed budget at window {number}")
        previous = row["end"]
        total += count
    return dict(image=image, windows=len(windows), started=starts[0], ended=previous,
                hours=(previous-starts[0])/3600, requests=total, audit_rows=windows[-1]["audit_id"],
                min_rps=min(w["rps"] for w in windows), max_p99_ms=max(w["p99_ms"] for w in windows),
                max_rss_kib=max(max(w["rss_kib"]) for w in windows),
                min_free_mib=min(w["free_mib"] for w in windows))


if __name__ == "__main__":
    print(json.dumps(report(Path(sys.argv[1]).read_text().splitlines()), indent=2))
