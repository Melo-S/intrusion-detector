import unittest
from evaluate import DEFAULT_RESULTS, KNOWN_SCENARIOS, coverage_warnings, evaluate


class EvaluateTests(unittest.TestCase):
    def test_expected_results(self):
        rows, counts = evaluate({"results": [
            {"capture": "network-traffic-1.pcapng", "alerts": []},
            {"capture": "traffic-many-ports.pcapng", "alerts": [{"rule": "port_scan"}]},
            {"capture": "traffic-repeated-connection.pcapng", "alerts": [{"rule": "repeated_syn"}]},
        ]})
        self.assertEqual(len(rows), 3)
        self.assertEqual(counts, {"TP": 2, "FP": 0, "TN": 1, "FN": 0})

    def test_missing_detection_and_normal_false_alarm(self):
        _, counts = evaluate({"results": [
            {"capture": "network-traffic-1.pcapng", "alerts": [{"rule": "port_scan"}]},
            {"capture": "traffic-repeated-connection.pcapng", "alerts": []},
        ]})
        self.assertEqual(counts, {"TP": 0, "FP": 1, "TN": 0, "FN": 1})

    def test_unexpected_alert_types_are_listed_without_changing_outcome(self):
        rows, counts = evaluate({"results": [
            {"capture": "traffic-many-ports.pcapng",
             "alerts": [{"rule": "port_scan"}, {"rule": "high_connection_rate"}]},
        ]})
        self.assertEqual(counts, {"TP": 1, "FP": 0, "TN": 0, "FN": 0})
        self.assertEqual(rows[0]["unexpected"], "high_connection_rate")

    def test_no_unexpected_alerts(self):
        rows, _ = evaluate({"results": [
            {"capture": "traffic-many-ports.pcapng", "alerts": [{"rule": "port_scan"}]},
        ]})
        self.assertEqual(rows[0]["unexpected"], "none")


class CoverageWarningTests(unittest.TestCase):
    def test_all_captures_present_gives_no_warnings(self):
        payload = {"results": [{"capture": name, "alerts": []} for name in KNOWN_SCENARIOS]}
        self.assertEqual(coverage_warnings(payload), [])

    def test_unreadable_capture_is_reported(self):
        payload = {
            "results": [{"capture": "network-traffic-1.pcapng", "alerts": []},
                        {"capture": "traffic-many-ports.pcapng", "alerts": []}],
            "errors": [{"capture": "traffic-repeated-connection.pcapng",
                        "error": "not a readable capture"}],
        }
        warnings = coverage_warnings(payload)
        self.assertEqual(len(warnings), 1)
        self.assertIn("traffic-repeated-connection.pcapng", warnings[0])
        self.assertIn("could not be read", warnings[0])

    def test_capture_that_was_not_run_is_reported(self):
        payload = {"results": [{"capture": "network-traffic-1.pcapng", "alerts": []}]}
        warnings = coverage_warnings(payload)
        self.assertEqual(len(warnings), 2)
        self.assertTrue(all("not in the results" in w for w in warnings))

    def test_paths_are_matched_by_filename(self):
        payload = {"results": [{"capture": f"C:\\captures\\{name}", "alerts": []}
                               for name in KNOWN_SCENARIOS]}
        self.assertEqual(coverage_warnings(payload), [])


class CommandLineTests(unittest.TestCase):
    def test_default_results_path_matches_detector_output(self):
        self.assertEqual(DEFAULT_RESULTS, "outputs/results.json")


if __name__ == "__main__":
    unittest.main()
