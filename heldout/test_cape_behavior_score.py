import unittest

from heldout.cape_behavior_score import has_dynamic_evidence, score_report


def signature(name, severity, confidence, categories, data):
    return {
        "name": name,
        "severity": severity,
        "weight": 1,
        "confidence": confidence,
        "categories": categories,
        "data": data,
    }


class CapeBehaviorScoreTest(unittest.TestCase):
    def test_excludes_static_yara(self):
        yara = signature("procmem_yara", 3, 100, ["malware"], [{"Hit": "rule"}])
        self.assertFalse(has_dynamic_evidence(yara))

    def test_scores_correlated_memory_execution(self):
        report = {
            "behavior": {"processtree": [{"pid": 1}], "processes": [{"calls": [{}, {}]}]},
            "signatures": [
                signature("injection_rwx", 2, 50, ["injection"], [{"pid": 1, "cid": 1}]),
                signature("thread_unbacked_memory", 3, 80, ["execution"], [{"unbacked_memory_threads": []}]),
                signature("unbacked_library_load", 3, 100, ["execution"], [{"unbacked_library_loads": []}]),
                signature("unbacked_process_creation", 3, 100, ["execution"], [{"unbacked_processes": []}]),
                signature("recon_systeminfo", 3, 100, ["discovery"], [{"pid": 1, "cid": 2}]),
                signature("procmem_yara", 3, 100, ["malware"], [{"Hit": "rule"}]),
            ],
        }
        result = score_report(report)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["score"], 7.0)
        self.assertEqual(result["verdict"], "HIGH_RISK")
        self.assertEqual(result["chain_bonus"], 1.0)
        self.assertNotIn("procmem_yara", result["evidence"])

    def test_missing_process_tree_is_infrastructure_failure(self):
        result = score_report({"behavior": {}, "signatures": []})
        self.assertEqual(result["status"], "NO_TELEMETRY")
        self.assertEqual(result["verdict"], "INFRA_FAILURE")
        self.assertIsNone(result["score"])

    def test_expanded_dynamic_keys_groups_and_chains(self):
        report = {
            "behavior": {"processtree": [{"pid": 1}], "processes": [{"calls": [{}]}]},
            "signatures": [
                signature("apc_injection", 3, 100, ["injection", "evasion"], [{"injection": "QueueUserAPC"}]),
                signature("suspicious_ntdll_disk_load", 3, 100, ["syscall", "anti-edr", "unhooking"], [{"unbacked_ntdll": True}]),
                signature("unbacked_process_enumeration", 3, 100, ["discovery", "reconnaissance"], [{"unbacked_process_enumerations": ["lsass.exe"]}]),
                signature("unbacked_registry_modification", 3, 100, ["persistence", "defense_evasion"], [{"unbacked_registry_modifications": ["HKCU\\Run"]}]),
            ],
        }
        result = score_report(report)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["chain_bonus"], 1.0)
        self.assertGreaterEqual(result["score"], 7.0)
        self.assertEqual(result["verdict"], "HIGH_RISK")
        self.assertEqual(len(result["evidence"]), 4)

    def test_ignores_runtime_noise_and_background_network(self):
        report = {
            "behavior": {"processtree": [{"pid": 1}], "processes": [{"calls": [{}]}]},
            "signatures": [
                signature("antidebug_setunhandledexceptionfilter", 1, 40, ["anti-debug"], [{"type": "call", "pid": 1, "cid": 1}]),
                signature("stealth_timeout", 1, 40, ["stealth"], [{"process": "x"}]),
                signature("dllload_suspicious_directory", 2, 50, ["side loading"], [{"type": "call", "pid": 1, "cid": 2}]),
                signature("antivm_checks_available_memory", 1, 100, ["antivm"], [{"type": "call", "pid": 1, "cid": 3}]),
                signature("network_http", 2, 30, ["network"], [{"url": "http://www.msftconnecttest.com/connecttest.txt"}]),
                signature("stealth_network", 1, 100, ["stealth"], [{"domain": "www.msftconnecttest.com"}, {"domain": "vmw-keyid-v2.microsoftaik.azure.net"}]),
                signature("network_icmp", 3, 100, ["network"], [{"ip": "192.168.183.136"}]),
                signature("network_questionable_http_path", 3, 100, ["network"], [{"url": "http://14.102.231.205/x.exe?cacheHostOrigin=download.windowsupdate.com"}]),
            ],
        }
        result = score_report(report)
        self.assertEqual(result["score"], 0.0)
        self.assertEqual(result["evidence"], [])

    def test_scores_http_request_without_pid_data(self):
        report = {
            "behavior": {"processtree": [{"pid": 1}], "processes": [{"calls": [{}]}]},
            "signatures": [signature("http_request", 2, 100, ["network"], [{"url": "127.0.0.1:8002//beacon"}])],
        }
        result = score_report(report)
        self.assertEqual(result["score"], 2.0)
        self.assertEqual(result["evidence"], ["http_request"])
        self.assertEqual(result["dimensions"][0]["name"], "network")

    def test_dead_connect_is_weightless_network_evidence(self):
        sig = signature("dead_connect", 1, 100, ["network"], [{"type": "call", "pid": 1, "cid": 1}, {"IP": "127.0.0.1:8002"}])
        sig["weight"] = 0
        report = {
            "behavior": {"processtree": [{"pid": 1}], "processes": [{"calls": [{}]}]},
            "signatures": [sig],
        }
        result = score_report(report)
        self.assertEqual(result["score"], 1.0)
        self.assertEqual(result["evidence"], ["dead_connect"])

    def test_geofence_maps_to_discovery_and_malware_category_is_static(self):
        report = {
            "behavior": {"processtree": [{"pid": 1}], "processes": [{"calls": [{}]}]},
            "signatures": [
                signature("language_check_registry", 1, 100, ["location_discovery", "geofence"], [{"regkey": "x"}]),
                signature("custom_yara", 3, 100, ["malware"], [{"type": "call", "pid": 1, "cid": 2}]),
            ],
        }
        result = score_report(report)
        self.assertEqual(result["evidence"], ["language_check_registry"])
        self.assertEqual(result["dimensions"][0]["name"], "discovery")
        self.assertEqual(result["score"], 1.0)


if __name__ == "__main__":
    unittest.main()
