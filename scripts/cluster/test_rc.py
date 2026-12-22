import json
import unittest

from rc import COMMIT, OCI
from rc_load import next_tick, rss_kib, validate
from rc_report import report


class ReleaseChecks(unittest.TestCase):
    def test_timer_coalescing(self):
        tick = 0
        for i in range(1, 241):
            tick = next_tick(tick, .125, tick + .0625)
            self.assertEqual(tick, i * .125)
        self.assertEqual(31, next_tick(tick, .125, 31))

    def test_process_memory(self):
        for value, want in [(b"12345", 12345), (b"34m", 34816), (b"1.5G", 1572864)]:
            self.assertEqual(rss_kib(b"PID RSS\n42 " + value), want)

    def test_decisions(self):
        deny = dict(typed=True, allowed=False, revision=3, matched_policy_id="deny")
        self.assertFalse(validate(deny, 3, "bob"))
        self.assertFalse(validate(dict(deny, matched_policy_id=""), 3, "charlie"))
        for user, rev, change in [("alice", 3, {}), ("charlie", 4, {}), ("bob", 3, {"allowed": True}),
                                  ("bob", 3, {"matched_policy_id": ""}), ("bob", 3, {"typed": False})]:
            with self.subTest(user=user, rev=rev, change=change), self.assertRaises(RuntimeError):
                validate(dict(deny, **change), rev, user)

    def test_report(self):
        # Synthetic boundary data for the offline parser, never used as release evidence.
        header = [f"authzly-dr-test {OCI} arm64 authzly v1.0.0-rc.1 ({COMMIT})",
                  "load soak strict required start 0"]
        samples = [json.dumps(dict(window=i, revision=i+2, percent=50, routed=720,
                                   high=False, ok=True, end=30*i, seconds=30, requests=1440,
                                   rps=48, p99_ms=500, rss_kib=[1, 768*1024], free_mib=4096,
                                   audit_id=3+i*1441)) for i in range(1, 2881)]
        log = header + samples + ["PASS soak"]
        self.assertEqual(report(log)["hours"], 24)
        for invalid in (log[:-1], log + log, log[:3] + log[4:], log[1:]):
            with self.assertRaises(RuntimeError):
                report(invalid)
        for change in [dict(p99_ms=501), dict(end=36), dict(ok=False), dict(routed=0),
                       dict(audit_id=1), dict(free_mib=4095), dict(window=2), dict(rps=47)]:
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                report(header + [json.dumps(dict(json.loads(samples[0]), **change))] + log[3:])


if __name__ == "__main__":
    unittest.main()
