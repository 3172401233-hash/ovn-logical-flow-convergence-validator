import json
import tempfile
import unittest
from contextlib import redirect_stdout
import io
from pathlib import Path

from ovn_flow_convergence.acceptance import run_validation
from ovn_flow_convergence.cli import main


class AcceptanceCliTests(unittest.TestCase):
    def test_quick_validation_writes_passing_gate_report(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            report = run_validation(
                quick=True,
                seeds=[82594],
                chaos_steps=10,
                output_dir=directory,
                write=True,
            )
            self.assertTrue(report["gates"]["passed"], report["gates"])
            result_path = Path(directory) / "result.json"
            report_path = Path(directory) / "ovn-flow-convergence-report.json"
            self.assertTrue(result_path.exists())
            self.assertTrue(report_path.exists())
            result = json.loads(result_path.read_text(encoding="utf-8"))
            self.assertTrue(result["passed"])

    def test_cli_narrative_command(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            return_code = main(["narrative", "--seed", "82594"])
        self.assertEqual(return_code, 0)
        payload = json.loads(output.getvalue())
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["counts"]["false_allow"], 0)


if __name__ == "__main__":
    unittest.main()
