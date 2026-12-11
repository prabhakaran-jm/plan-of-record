import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "extract-plan.py"

spec = importlib.util.spec_from_file_location(
    "extract_plan", SCRIPT
)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ExtractPlanTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.root = Path(self.temp.name)
        self.plan = self.root / "test.tfplan"
        self.document = self.root / "test.json"

        self.plan.write_bytes(b"synthetic-plan")

        self.data = {
            "format_version": "1.2",
            "terraform_version": "1.17.3",
            "planned_values": {"root_module": {}},
            "resource_changes": [
                {
                    "address": "terraform_data.example",
                    "change": {"actions": ["create"]},
                }
            ],
        }

    def extract(self):
        self.document.write_text(json.dumps(self.data))
        return module.extract(self.plan, self.document)

    def test_valid_plan(self):
        result = self.extract()
        self.assertEqual(
            result["resource_changes"][0]["address"],
            "terraform_data.example",
        )
        self.assertEqual(len(result["planFingerprint"]), 64)

    def test_unsupported_format(self):
        self.data["format_version"] = "2.0"
        with self.assertRaises(ValueError):
            self.extract()

    def test_missing_planned_values(self):
        del self.data["planned_values"]
        with self.assertRaises(ValueError):
            self.extract()

    def test_missing_resource_changes(self):
        del self.data["resource_changes"]
        with self.assertRaises(ValueError):
            self.extract()

    def test_empty_resource_changes(self):
        self.data["resource_changes"] = []
        with self.assertRaises(ValueError):
            self.extract()

    def test_unknown_action(self):
        self.data["resource_changes"][0]["change"]["actions"] = [
            "forget"
        ]
        with self.assertRaises(ValueError):
            self.extract()

    def test_duplicate_address(self):
        self.data["resource_changes"].append(
            dict(self.data["resource_changes"][0])
        )
        with self.assertRaises(ValueError):
            self.extract()

    def test_resource_move(self):
        self.data["resource_changes"][0][
            "previous_address"
        ] = "terraform_data.old"

        with self.assertRaises(ValueError):
            self.extract()

    def test_resource_drift(self):
        self.data["resource_drift"] = [
            {"address": "terraform_data.example"}
        ]
        with self.assertRaises(ValueError):
            self.extract()

    def test_errored_plan(self):
        self.data["errored"] = True
        with self.assertRaises(ValueError):
            self.extract()

    def test_import(self):
        self.data["resource_changes"][0][
            "change"
        ]["importing"] = {"id": "example"}

        with self.assertRaises(ValueError):
            self.extract()

    def test_output_changes(self):
        self.data["output_changes"] = {
            "endpoint": {
                "change": {
                    "actions": ["update"]
                }
            }
        }
        with self.assertRaises(ValueError):
            self.extract()


    def test_empty_output_changes_allowed(self):
        self.data["output_changes"] = {}
        result = self.extract()
        self.assertEqual(len(result["resource_changes"]), 1)

    def test_output_noop_requires_review(self):
        self.data["output_changes"] = {
            "endpoint": {
                "change": {"actions": ["no-op"]}
            }
        }
        with self.assertRaises(ValueError):
            self.extract()

    def test_malformed_output_changes_rejected(self):
        self.data["output_changes"] = []
        with self.assertRaises(ValueError):
            self.extract()


if __name__ == "__main__":
    unittest.main()
