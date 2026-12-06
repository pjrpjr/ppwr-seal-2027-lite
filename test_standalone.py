"""Standalone adversarial unit tests for ppwr-seal-2027-lite (zero sovereign_core imports)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import ppwr_seal_2027_lite as pw


class PpwrSealLiteTests(unittest.TestCase):
    def test_zero_sovereign_core_imports_and_zero_cdn_docs(self) -> None:
        src = (HERE / "ppwr_seal_2027_lite.py").read_text(encoding="utf-8")
        self.assertNotIn("import sovereign_core", src)
        self.assertNotIn("from sovereign_core", src)
        html_doc = (HERE / "docs" / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("cdn.jsdelivr", html_doc)
        self.assertNotIn("unpkg.com", html_doc)
        self.assertNotIn("fonts.googleapis", html_doc)

    def test_examples_pass_drift_and_pfas_void_fail_closed(self) -> None:
        p_ok = json.loads((HERE / "examples" / "ppwr_food_contact_pass.json").read_text(encoding="utf-8"))
        rep_ok = pw.audit_ppwr_package(p_ok, lims_csv_path=HERE / "examples" / "lims_pfas_pass.csv")
        self.assertTrue(rep_ok["ppwr_doc_gate_pass"], rep_ok["blockers"])
        self.assertEqual(rep_ok["exit_code"], 0)
        self.assertFalse(rep_ok["formulation_drift_detected"])
        self.assertEqual(rep_ok["tested_bom_merkle_root"], rep_ok["shipped_lot_bom_merkle_root"])
        self.assertTrue(rep_ok["art24_2028_empty_space_ready"])

        p_drift = json.loads((HERE / "examples" / "ppwr_fail_formulation_drift.json").read_text(encoding="utf-8"))
        rep_drift = pw.audit_ppwr_package(p_drift)
        self.assertFalse(rep_drift["ppwr_doc_gate_pass"])
        self.assertEqual(rep_drift["exit_code"], 2)
        self.assertTrue(rep_drift["formulation_drift_detected"])
        self.assertIn("FORMULATION_DRIFT_RETEST_REQUIRED", " | ".join(rep_drift["blockers"]))

        p_bad = json.loads((HERE / "examples" / "ppwr_fail_pfas_and_void.json").read_text(encoding="utf-8"))
        rep_bad = pw.audit_ppwr_package(p_bad)
        self.assertFalse(rep_bad["ppwr_doc_gate_pass"])
        jb = " | ".join(rep_bad["blockers"])
        self.assertIn("ART5_TARGETED_SINGLE_PFAS_EXCEEDS_25_PPB", jb)
        self.assertIn("ART5_TOTAL_FLUORINE_GE_50_PPM_REQUIRES_NON_PFAS_PROOF", jb)
        self.assertIn("ART24_VOID_SPACE_EXCEEDS_50_PCT", jb)

    def test_cli_exit_codes_and_doc_export(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            doc_out = Path(td) / "eu_doc_art39.json"
            p_ok = subprocess.run(
                [
                    sys.executable, str(HERE / "ppwr_seal_2027_lite.py"),
                    "--package", str(HERE / "examples" / "ppwr_food_contact_pass.json"),
                    "--lims-csv", str(HERE / "examples" / "lims_pfas_pass.csv"),
                    "--export-doc", str(doc_out),
                    "--format", "json",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertTrue(doc_out.is_file())
            doc = json.loads(doc_out.read_text(encoding="utf-8"))
            self.assertEqual(doc["schema"], "eu.ppwr.2025_40.annex_viii.doc.v1")

            p_fail = subprocess.run(
                [
                    sys.executable, str(HERE / "ppwr_seal_2027_lite.py"),
                    "--package", str(HERE / "examples" / "ppwr_fail_formulation_drift.json"),
                    "--format", "json",
                ],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(p_fail.returncode, 2)


if __name__ == "__main__":
    unittest.main()
