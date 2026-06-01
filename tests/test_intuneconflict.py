import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from intuneconflict import (  # noqa: E402
    canonical_setting_id,
    effective_targets,
    targets_overlap,
    detect,
)

HERE = os.path.dirname(__file__)
SAMPLE = os.path.abspath(os.path.join(HERE, "..", "examples", "export.sample.json"))


class TestCanonical(unittest.TestCase):
    def test_prefers_explicit_id(self):
        self.assertEqual(canonical_setting_id({"id": "foo_bar", "alias": "Foo"}), "foo_bar")

    def test_alias_fallback_builtin(self):
        # No id; the built-in alias map resolves the display name to a canonical id.
        cid = canonical_setting_id({"alias": "Logon Options"})
        self.assertEqual(cid, "device_vendor_msft_policy_config_internetexplorer_logonoptions")

    def test_alias_fallback_normalized_name(self):
        self.assertEqual(canonical_setting_id({"alias": "  Some Setting "}), "some setting")

    def test_no_identity_returns_empty(self):
        self.assertEqual(canonical_setting_id({}), "")

    def test_export_alias_map_extends(self):
        cid = canonical_setting_id({"alias": "My Name"}, {"My Name": "canon_x"})
        self.assertEqual(cid, "canon_x")


class TestTargets(unittest.TestCase):
    def test_effective_targets_split(self):
        inc, exc = effective_targets(
            {"assignments": [
                {"target": "g1", "intent": "apply"},
                {"target": "g2", "intent": "exclude"},
            ]}
        )
        self.assertEqual(inc, {"g1"})
        self.assertEqual(exc, {"g2"})

    def test_group_level_overlap(self):
        p1 = {"assignments": [{"target": "g1"}]}
        p2 = {"assignments": [{"target": "g1"}]}
        ok, _ = targets_overlap(p1, p2)
        self.assertTrue(ok)

    def test_group_level_no_overlap(self):
        p1 = {"assignments": [{"target": "g1"}]}
        p2 = {"assignments": [{"target": "g2"}]}
        ok, _ = targets_overlap(p1, p2)
        self.assertFalse(ok)

    def test_device_level_overlap(self):
        p1 = {"assignments": [{"target": "gA"}]}
        p2 = {"assignments": [{"target": "gB"}]}
        mem = {"gA": ["d1", "d2"], "gB": ["d2", "d3"]}
        ok, why = targets_overlap(p1, p2, mem)
        self.assertTrue(ok)
        self.assertIn("d2", why)

    def test_all_devices_intersects(self):
        p1 = {"assignments": [{"target": "allDevices"}]}
        p2 = {"assignments": [{"target": "gB"}]}
        ok, _ = targets_overlap(p1, p2)
        self.assertTrue(ok)

    def test_no_assignment_no_overlap(self):
        p1 = {"assignments": []}
        p2 = {"assignments": [{"target": "gB"}]}
        ok, _ = targets_overlap(p1, p2)
        self.assertFalse(ok)


class TestDetectSample(unittest.TestCase):
    def setUp(self):
        with open(SAMPLE, "r", encoding="utf-8") as fh:
            self.export = json.load(fh)
        self.result = detect(self.export)

    def test_three_conflicts(self):
        self.assertEqual(len(self.result["conflicts"]), 3, self.result["conflicts"])

    def test_one_duplicate(self):
        self.assertEqual(len(self.result["duplicates"]), 1)

    def test_native_invisible_oma_conflict(self):
        n = self.result["stats"]["native_invisible_conflicts"]
        self.assertEqual(n, 1)
        oma = [c for c in self.result["conflicts"] if c["native_invisible"]]
        self.assertEqual(len(oma), 1)
        self.assertIn("BitLocker", oma[0]["setting_id"])

    def test_cross_name_match_via_alias(self):
        # The IE logon-options conflict only appears if the Admin Template name
        # and the Baseline id were normalized to the same canonical identity.
        ie = [
            c for c in self.result["conflicts"]
            if c["setting_id"] == "device_vendor_msft_policy_config_internetexplorer_logonoptions"
        ]
        self.assertEqual(len(ie), 1, "alias normalization failed to match cross-name setting")

    def test_cross_type_note(self):
        cross = [c for c in self.result["conflicts"] if "cross-policy-type" in c.get("note", "")]
        self.assertTrue(cross)

    def test_stats_counts(self):
        s = self.result["stats"]
        self.assertEqual(s["policies"], 7)
        self.assertEqual(s["canonical_settings"], 4)
        self.assertEqual(s["settings_skipped_no_identity"], 0)


class TestClean(unittest.TestCase):
    def test_clean_export(self):
        export = {
            "policies": [
                {"name": "A", "type": "settingsCatalog",
                 "assignments": [{"target": "g1"}],
                 "settings": [{"id": "x", "value": 1}]},
                {"name": "B", "type": "settingsCatalog",
                 "assignments": [{"target": "g2"}],
                 "settings": [{"id": "x", "value": 0}]},
            ]
        }
        r = detect(export)
        self.assertEqual(len(r["conflicts"]), 0)  # different groups, no membership overlap


class TestCli(unittest.TestCase):
    def test_cli_exit_one_on_conflicts(self):
        repo = os.path.abspath(os.path.join(HERE, ".."))
        proc = subprocess.run(
            [sys.executable, "-m", "intuneconflict", "scan", SAMPLE],
            capture_output=True, text=True, cwd=repo,
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertIn("CONFLICTS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
