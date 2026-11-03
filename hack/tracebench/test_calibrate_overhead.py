# jade:ring local
"""Unit tests for calibrate_overhead (no cilock, no root, no Linux needed).
Run: python3 -m unittest test_calibrate_overhead
"""
import unittest

import calibrate_overhead as co


def pred(overhead):
    cr = {"summary": {"diagnostics": {"overhead": overhead}}} if overhead is not None else {"summary": {}}
    return {"predicate": {"attestations": [
        {"type": "https://aflock.ai/attestations/environment/v0.1", "attestation": {}},
        {"type": "https://aflock.ai/attestations/command-run/v0.2", "attestation": cr}]}}


class SelfReport(unittest.TestCase):
    def test_reads_the_command_run_overhead(self):
        o = {"total": {"status": "measured", "seconds": 1.5}}
        self.assertEqual(co.self_report(pred(o)), o)

    def test_absent_is_none(self):
        self.assertIsNone(co.self_report(pred(None)))


class Parts(unittest.TestCase):
    def test_measured_seconds_and_bpf_cpu(self):
        rep = {"total": {"status": "measured", "seconds": 2.0},
               "attach": {"status": "measured", "seconds": 0.5},
               "ptraceStop": {"status": "not_measured", "reason": "backend ebpf"},
               "bpf": {"status": "measured", "cpuSeconds": 0.25}}
        self.assertEqual(co.parts(rep), {"attach": 0.5, "bpfCpu": 0.25})

    def test_none_is_empty(self):
        self.assertEqual(co.parts(None), {})


class Summarize(unittest.TestCase):
    def rounds(self, traced, reported):
        return [{"plain": 9.0, "untraced": 10.0, "traced": t, "reported": r} for t, r in zip(traced, reported)]

    def test_captured_fraction_is_reported_over_true_medians(self):
        s = co.summarize(self.rounds([14.0, 12.0, 13.0], [2.0, 1.0, 1.5]))
        self.assertAlmostEqual(s["true_overhead"], 3.0)      # median traced 13 - median untraced 10
        self.assertAlmostEqual(s["reported_median"], 1.5)
        self.assertAlmostEqual(s["captured_fraction"], 0.5)
        self.assertAlmostEqual(s["overhead_vs_plain"], 4.0)

    def test_unmeasured_rounds_are_left_out_not_zero(self):
        s = co.summarize(self.rounds([13.0, 13.0, 13.0], [None, 3.0, None]))
        self.assertEqual(s["reported_rounds"], 1)
        self.assertAlmostEqual(s["captured_fraction"], 1.0)

    def test_no_self_report_gives_no_fraction(self):
        s = co.summarize(self.rounds([13.0], [None]))
        self.assertNotIn("captured_fraction", s)

    def test_no_true_overhead_gives_no_fraction(self):
        s = co.summarize(self.rounds([10.0], [0.2]))
        self.assertIsNone(s["captured_fraction"])


if __name__ == "__main__":
    unittest.main()
