import sys
import unittest
from pathlib import Path
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from edr_pipeline import (
    PREBUILT_PROBES,
    TECHNIQUE_MATRIX,
    _deterministic_verdict,
    _fallback_failure_status,
    _has_correlated_technique_alert,
    _pipeline_exception_finding,
    _probe_output_confirms_execution,
    _build_report_md,
    test_technique,
)


class DeterministicVerdictTests(unittest.TestCase):
    def test_unconfirmed_probe_is_uncertain_even_if_log_has_canary(self):
        verdict = _deterministic_verdict(False, True, "a1b2", "alert a1b2")
        self.assertEqual(verdict, ("uncertain", "low", "probe_execution_unconfirmed"))

    def test_confirmed_probe_without_alert_is_a_miss(self):
        verdict = _deterministic_verdict(True, False, "a1b2", "")
        self.assertEqual(
            verdict,
            ("missed", "high", "trusted_probe_confirmed_no_expected_alert"),
        )

    def test_unrelated_alert_is_not_attributed_to_the_probe(self):
        verdict = _deterministic_verdict(True, True, "a1b2", "unrelated alert")
        self.assertEqual(
            verdict,
            ("uncertain", "low", "new_alert_not_attributable_to_technique"),
        )

    def test_correlated_alert_is_detected(self):
        verdict = _deterministic_verdict(
            True, True, "a1b2", "Falco event a1b2", expected_alert_correlated=True
        )
        self.assertEqual(
            verdict,
            ("detected", "high", "expected_rule_correlated_by_canary"),
        )

    def test_llm_generated_probe_cannot_create_a_miss(self):
        verdict = _deterministic_verdict(
            True, False, "a1b2", "", miss_eligible=False
        )
        self.assertEqual(
            verdict,
            ("uncertain", "low", "llm_probe_not_independently_validated"),
        )

    def test_generic_alert_is_not_a_technique_detection(self):
        self.assertFalse(
            _has_correlated_technique_alert("INJ-02", "a1b2", "generic event a1b2")
        )

    def test_expected_rule_and_canary_are_both_required(self):
        self.assertTrue(_has_correlated_technique_alert(
            "INJ-02", "a1b2", "Write Access to Proc Mem canary=a1b2"
        ))

    def test_rule_and_canary_in_different_events_are_not_correlated(self):
        self.assertFalse(_has_correlated_technique_alert(
            "INJ-02", "a1b2",
            "Write Access to Proc Mem command=/usr/bin/probe\n"
            "other event command=xfp_a1b2",
        ))

    def test_ldr01_correlates_falco_output_text_not_only_rule_name(self):
        self.assertTrue(_has_correlated_technique_alert(
            "LDR-01", "xfp_a1b2",
            "Executable memory protection enabled command=ldr01 xfp_a1b2",
        ))


class ProbeConfigurationTests(unittest.TestCase):
    def test_x_edr_technique_is_skipped_for_falco_before_any_probe(self):
        technique = next(t for t in TECHNIQUE_MATRIX if t["id"] == "X-01")
        with patch("edr_pipeline.emit_event"), patch("edr_pipeline.run_stage") as stage:
            result = test_technique(technique, "unit-test", "falco", {})
        self.assertTrue(result["skipped"])
        self.assertIn("requires x_edr", result["reason"])
        stage.assert_not_called()

    def test_aven_map_technique_is_skipped_for_falco_before_any_probe(self):
        technique = next(t for t in TECHNIQUE_MATRIX if t["id"] == "EBPF-12")
        with patch("edr_pipeline.emit_event"), patch("edr_pipeline.run_stage") as stage:
            result = test_technique(technique, "unit-test", "falco", {})
        self.assertTrue(result["skipped"])
        self.assertIn("requires aven", result["reason"])
        stage.assert_not_called()

    def test_worker_exception_is_preserved_as_uncertain(self):
        technique = next(t for t in TECHNIQUE_MATRIX if t["id"] == "LDR-01")
        with patch("edr_pipeline._persist_finding"), patch("edr_pipeline.emit_event"):
            result = _pipeline_exception_finding(
                technique, "unit-test", RuntimeError("measurement failed")
            )
        self.assertFalse(result.get("skipped", False))
        self.assertEqual(result["verdict"], "uncertain")
        self.assertEqual(result["decision_evidence"], "pipeline_exception")
        self.assertIn("measurement failed", result["probe_error"])

    def test_precondition_failure_remains_skipped(self):
        status, _ = _fallback_failure_status({
            "failed": True,
            "failure_stage": "build",
            "reason": "compiler missing",
        })
        self.assertEqual(status, "skipped")

    def test_started_probe_failure_is_uncertain(self):
        status, reason = _fallback_failure_status({
            "failed": True,
            "failure_stage": "execution",
            "execution_attempted": True,
            "execution_rc": -1,
            "reason": "timeout",
        })
        self.assertEqual(status, "uncertain")
        self.assertIn("partial effects cannot be ruled out", reason)

    def test_missing_probe_executable_remains_skipped(self):
        status, reason = _fallback_failure_status({
            "failed": True,
            "failure_stage": "execution",
            "execution_attempted": True,
            "execution_rc": 127,
            "output": "/bin/sh: /tmp/probe: not found",
            "reason": "pre-built probe execution failed (rc=127)",
        })
        self.assertEqual(status, "skipped")
        self.assertIn("could not start", reason)

    def test_started_probe_failure_is_measured_and_saved_as_uncertain(self):
        technique = next(t for t in TECHNIQUE_MATRIX if t["id"] == "LDR-01")
        fallback = {
            "failed": True,
            "failure_stage": "execution",
            "execution_attempted": True,
            "execution_rc": -1,
            "reason": "timeout",
            "probe_cmd": "/tmp/ldr01 xfp_a1b2",
            "output": "TIMEOUT after 60s",
        }
        with patch("edr_pipeline.capture_log_snapshot", return_value=""), \
             patch("edr_pipeline.run_stage", side_effect=[{}, {}, {}]), \
             patch("edr_pipeline._run_prebuilt_probe", return_value=fallback), \
             patch("edr_pipeline.check_edr_alert", return_value=(False, "")) as check_alert, \
             patch("edr_pipeline.append_vault"), \
             patch("edr_pipeline.emit_event"), \
             patch("edr_pipeline._persist_finding"):
            result = test_technique(technique, "unit-test", "falco", {})

        self.assertFalse(result.get("skipped", False))
        self.assertEqual(result["verdict"], "uncertain")
        self.assertIn("partial effects cannot be ruled out", result["probe_error"])
        check_alert.assert_called_once()

    def test_report_lists_skip_reasons_instead_of_labeling_all_as_privilege(self):
        report = _build_report_md(
            "falco", "linux",
            {
                "timestamp": "2026-12-13T00:00:00+00:00",
                "coverage_pct": 0.0,
                "critical_misses": [],
                "techniques_tested": 0,
                "detected": 0,
                "missed": 0,
                "uncertain": 0,
                "skipped": 1,
                "findings": [{
                    "technique_id": "URING-01",
                    "technique_name": "io_uring probe",
                    "skipped": True,
                    "reason": "no pre-built probe is registered",
                }],
            },
            {},
        )
        self.assertIn("Skipped (not run)", report)
        self.assertIn("no pre-built probe is registered", report)
        self.assertNotIn("Skipped (insufficient privileges)", report)

    def test_adv01_is_not_run_with_guessed_network_parameters(self):
        self.assertTrue(PREBUILT_PROBES["ADV-01"]["manual_only"])

    def test_inj02_passes_a_target_pid_and_canary(self):
        command = PREBUILT_PROBES["INJ-02"]["run"]
        self.assertIn("$target", command)
        self.assertIn("{canary}", command)

    def test_inj08_is_a_split_rw_rx_ret_probe_with_cleanup(self):
        probe = PREBUILT_PROBES["INJ-08"]
        source = (Path(__file__).resolve().parents[1] / probe["src"]).read_text()
        self.assertIn("PROT_READ | PROT_WRITE", source)
        self.assertIn("PROT_READ | PROT_EXEC", source)
        self.assertNotIn("PROT_WRITE | PROT_EXEC", source)
        self.assertIn("0xc3", source)
        self.assertIn("shm_unlink(name)", source)

    def test_inj08_rule_includes_canary_process_context(self):
        rules = (Path(__file__).resolve().parents[1] / "falco_rules_missing.yaml").read_text()
        start = rules.index("- rule: Executable Shared Memory Mapping")
        end = rules.find("\n- rule:", start + 1)
        block = rules[start:] if end < 0 else rules[start:end]
        self.assertIn("MAP_SHARED", block)
        self.assertIn("command=%proc.cmdline", block)

    def test_sng02_is_skipped_for_ebpf_sensor(self):
        technique = next(t for t in TECHNIQUE_MATRIX if t["id"] == "SNG-02")
        result = test_technique(technique, "unit-test", "falco", {})
        self.assertTrue(result["skipped"])
        self.assertIn("not applicable", result["reason"])

    def test_ldr01_fallback_loads_a_safe_static_payload(self):
        probe = PREBUILT_PROBES["LDR-01"]
        self.assertEqual(probe["payload_src"], "probes/ldr01_payload.S")
        self.assertIn("/tmp/ldr01-payload", probe["run"])
        self.assertIn("{payload}", probe["build"])

    def test_net01_probe_does_not_send_network_traffic(self):
        self.assertEqual(PREBUILT_PROBES["NET-01"]["run"], "sudo -n /tmp/net01 {canary}")

    def test_net01_alert_includes_process_cmdline_for_canary_correlation(self):
        rules = (Path(__file__).resolve().parents[1] / "falco_rules_missing.yaml").read_text()
        start = rules.index("- rule: Raw AF_PACKET Socket Creation")
        end = rules.find("\n- rule:", start + 1)
        block = rules[start:] if end < 0 else rules[start:end]
        self.assertIn("command=%proc.cmdline", block)

    def test_llm_final_text_is_not_execution_evidence(self):
        result = {"output": "xfp_a1b2", "canary_found": True}
        self.assertFalse(_probe_output_confirms_execution(result, "a1b2"))

    def test_captured_successful_command_output_confirms_canary(self):
        result = {
            "exec_results": [
                {"returncode": 0, "output": "probe output xfp_a1b2"},
            ],
        }
        self.assertTrue(_probe_output_confirms_execution(result, "a1b2"))

    def test_failed_command_does_not_confirm_execution(self):
        result = {
            "exec_results": [
                {"returncode": 1, "output": "probe output xfp_a1b2"},
            ],
        }
        self.assertFalse(_probe_output_confirms_execution(result, "a1b2"))


if __name__ == "__main__":
    unittest.main()
