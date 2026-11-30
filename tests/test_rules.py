"""Rule tests are synthetic and do not establish performance on real captures."""
import unittest

from cache_ids.models import PacketEvent, RuleConfig
from cache_ids.rules import RuleDetector, peak_source_syns


def syn(t, port, src="192.168.56.1", dst="192.168.56.101"):
    return PacketEvent(t, src, dst, "TCP", port, True, 45000, 4)


class RuleTests(unittest.TestCase):
    def test_port_scan_detects_twenty_distinct_ports(self):
        det = RuleDetector()
        alerts = [a for i in range(20) for a in det.process(syn(i / 10, 1000 + i))]
        self.assertEqual([a.rule for a in alerts], ["port_scan"])

    def test_repeats_do_not_count_as_scan(self):
        det = RuleDetector()
        alerts = [a for i in range(30) for a in det.process(syn(i, 445))]
        self.assertEqual([a.rule for a in alerts], ["repeated_syn"])

    def test_no_false_alert_for_sparse_syns(self):
        det = RuleDetector()
        alerts = [a for i in range(8) for a in det.process(syn(i * 3, 443))]
        self.assertEqual(alerts, [])

    def test_scanning_outside_window_does_not_count(self):
        det = RuleDetector()
        alerts = [a for i in range(25) for a in det.process(syn(i, 2000 + i))]
        self.assertEqual(alerts, [])

    def test_non_syn_ignored(self):
        det = RuleDetector()
        for i in range(80):
            self.assertFalse(det.process(PacketEvent(i / 10, "1.2.3.4", "5.6.7.8", "UDP", i + 300)))

    def test_optional_rate_only_when_baseline_given(self):
        events = [syn(i / 10, 443) for i in range(30)]
        d1, d2 = RuleDetector(), RuleDetector(baseline_syn_rate=0.3)
        off = [a for p in events for a in d1.process(p)]
        on = [a for p in events for a in d2.process(p)]
        self.assertNotIn("high_connection_rate", [a.rule for a in off])
        self.assertIn("high_connection_rate", [a.rule for a in on])

    def test_cooldown_suppresses_duplicate_alerts(self):
        det = RuleDetector()
        alerts = [a for i in range(50) for a in det.process(syn(i / 10, i + 1000))]
        self.assertEqual(sum(a.rule == "port_scan" for a in alerts), 1)

    def test_custom_threshold(self):
        det = RuleDetector(RuleConfig(scan_ports=3))
        alerts = [a for i in range(3) for a in det.process(syn(i / 10, 800 + i))]
        self.assertEqual([a.rule for a in alerts], ["port_scan"])

    def test_peak_baseline_ignores_normal_burst(self):
        # 51 SYNs in 10 s is what normal browsing did, so no rate alert
        det = RuleDetector(baseline_peak_syns=51)
        alerts = [a for i in range(51) for a in det.process(syn(i / 10, 443))]
        self.assertNotIn("high_connection_rate", [a.rule for a in alerts])

    def test_peak_baseline_flags_large_burst(self):
        det = RuleDetector(RuleConfig(repeated_syns=10_000), baseline_peak_syns=51)
        alerts = [a for i in range(153) for a in det.process(syn(i / 100, 443))]
        rate = [a for a in alerts if a.rule == "high_connection_rate"]
        self.assertEqual(len(rate), 1)
        self.assertEqual(rate[0].threshold, 153)

    def test_peak_source_syns_counts_busiest_window(self):
        events = [syn(i, 443) for i in range(5)] + [syn(100 + i / 10, 443) for i in range(12)]
        events.append(syn(0, 443, src="10.0.0.9"))
        self.assertEqual(peak_source_syns(events, 10), 12)

    def test_continuous_activity_gives_one_alert(self):
        # same pattern as the repeated connection capture (1 SYN every ~0.9 s)
        det = RuleDetector()
        alerts = [a for i in range(134) for a in det.process(syn(i * 0.9, 445))]
        self.assertEqual(sum(a.rule == "repeated_syn" for a in alerts), 1)

    def test_new_alert_after_quiet_period(self):
        det = RuleDetector()
        first = [a for i in range(30) for a in det.process(syn(i, 445))]
        second = [a for i in range(30) for a in det.process(syn(500 + i, 445))]
        self.assertEqual(len(first) + len(second), 2)


if __name__ == "__main__":
    unittest.main()
