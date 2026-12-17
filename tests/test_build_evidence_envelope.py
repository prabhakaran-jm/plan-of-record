import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "build-evidence-envelope.py"
GOLDEN = ROOT / "tests" / "fixtures" / "evidence-golden.json"

spec = importlib.util.spec_from_file_location("build_evidence_envelope", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

SHA = "a" * 40
FP = "c" * 64


def reduced(resources=None, **overrides):
    data = {
        "terraformVersion": "1.9.8",
        "formatVersion": "1.2",
        "planFingerprint": FP,
        "resource_changes": resources
        if resources is not None
        else [{"address": "terraform_data.approved_change", "change": {"actions": ["update"]}}],
    }
    data.update(overrides)
    return data


def build(r=None, issue="10001", revision=3, sha=SHA):
    return module.build(r if r is not None else reduced(), issue, revision, sha)


class GoldenVectorTests(unittest.TestCase):
    """The same vector is asserted by forge-app/tests/evidenceEnvelope.test.mjs."""

    def setUp(self):
        self.golden = json.loads(GOLDEN.read_text())

    def test_canonical_bytes_match(self):
        self.assertEqual(module.canonicalize(self.golden["envelope"]), self.golden["canonical"])

    def test_digest_and_audience_match(self):
        self.assertEqual(module.envelope_digest(self.golden["envelope"]), self.golden["digest"])
        self.assertEqual(module.expected_audience(self.golden["envelope"]), self.golden["audience"])
        self.assertEqual(len(self.golden["audience"]), 78)

    def test_key_order_does_not_matter(self):
        self.assertEqual(module.canonicalize(self.golden["shuffled"]), self.golden["canonical"])

    def test_digest_is_independent_sha256_of_the_bytes(self):
        digest = hashlib.sha256(self.golden["canonical"].encode()).hexdigest()
        self.assertEqual(self.golden["digest"], "sha256:" + digest)

    def test_golden_envelope_passes_validation(self):
        module.validate(self.golden["envelope"])


class CanonicalFormTests(unittest.TestCase):
    def test_no_whitespace_and_fixed_top_level_order(self):
        text = module.canonicalize(build())
        self.assertNotIn(" ", text)
        self.assertNotIn("\n", text)
        order = [
            "commitSha", "contractRevision", "formatVersion", "issueId",
            "planFingerprint", "resource_changes", "schemaVersion", "terraformVersion",
        ]
        positions = [text.index('"%s":' % key) for key in order]
        self.assertEqual(positions, sorted(positions))

    def test_resources_sorted_in_byte_order_and_action_order_kept(self):
        r = reduced([
            {"address": "b.x", "change": {"actions": ["delete", "create"]}},
            {"address": "a.x", "change": {"actions": ["create", "delete"]}},
            {"address": "A.x", "change": {"actions": ["no-op"]}},
        ])
        envelope = build(r)
        self.assertEqual([x["address"] for x in envelope["resource_changes"]], ["A.x", "a.x", "b.x"])
        text = module.canonicalize(envelope)
        self.assertIn('["delete","create"]', text)
        self.assertIn('["create","delete"]', text)

    def test_quotes_in_address_are_escaped(self):
        r = reduced([{"address": 'module.a.b["k"]', "change": {"actions": ["create"]}}])
        text = module.canonicalize(build(r))
        self.assertIn('module.a.b[\\"k\\"]', text)
        json.loads(text)  # still valid JSON

    def test_output_is_valid_json_round_trip(self):
        text = module.canonicalize(build())
        self.assertEqual(module.canonicalize(json.loads(text)), text)

    def test_every_field_change_changes_the_digest(self):
        base = module.envelope_digest(build())
        variants = [
            build(issue="10002"),
            build(revision=4),
            build(sha="b" * 40),
            build(reduced(planFingerprint="d" * 64)),
            build(reduced(terraformVersion="1.9.9")),
            build(reduced(formatVersion="1.3")),
            build(reduced([{"address": "x.y", "change": {"actions": ["create"]}}])),
        ]
        for v in variants:
            self.assertNotEqual(module.envelope_digest(v), base)

    def test_delete_create_differs_from_create_delete(self):
        a = build(reduced([{"address": "a.b", "change": {"actions": ["delete", "create"]}}]))
        b = build(reduced([{"address": "a.b", "change": {"actions": ["create", "delete"]}}]))
        self.assertNotEqual(module.envelope_digest(a), module.envelope_digest(b))


class ValidationTests(unittest.TestCase):
    def rejects(self, **kwargs):
        with self.assertRaises(module.EnvelopeError):
            build(**kwargs)

    def test_bad_issue_ids(self):
        for issue in ["", "0", "01", "abc", "1" * 21, " 10001", 10001]:
            self.rejects(issue=issue)

    def test_bad_revisions(self):
        for revision in [0, -1, 2147483648, 1.5, "3", True, None]:
            self.rejects(revision=revision)

    def test_bad_commit_sha(self):
        for sha in ["", "A" * 40, "a" * 39, "a" * 41, None]:
            self.rejects(sha=sha)

    def test_bad_fingerprint_and_versions(self):
        for r in [
            reduced(planFingerprint="C" * 64),
            reduced(planFingerprint="c" * 63),
            reduced(terraformVersion="v1.9.8"),
            reduced(terraformVersion=None),
            reduced(formatVersion="1.2.3"),
        ]:
            self.rejects(r=r)

    def test_non_ascii_and_control_characters_rejected(self):
        for address in ["ünï.x", "a\tb", "a b", "a\x00b", "a\u200bb"]:
            self.rejects(r=reduced([{"address": address, "change": {"actions": ["create"]}}]))

    def test_unsupported_actions_rejected(self):
        for actions in [[], ["destroy"], ["replace"], ["update", "create"], ["create", "create"], "create", None]:
            self.rejects(r=reduced([{"address": "a.b", "change": {"actions": actions}}]))

    def test_forget_is_well_formed(self):
        build(reduced([{"address": "a.b", "change": {"actions": ["forget"]}}]))

    def test_duplicates_and_empty_rejected(self):
        self.rejects(r=reduced([]))
        self.rejects(r=reduced([
            {"address": "a.b", "change": {"actions": ["create"]}},
            {"address": "a.b", "change": {"actions": ["create"]}},
        ]))

    def test_too_many_resources_rejected(self):
        many = [{"address": "r.n%04d" % i, "change": {"actions": ["create"]}} for i in range(501)]
        self.rejects(r=reduced(many))
        ok = [{"address": "r.n%04d" % i, "change": {"actions": ["create"]}} for i in range(500)]
        build(reduced(ok))

    def test_sensitive_keys_rejected_at_every_level(self):
        for key in ["before", "after", "after_unknown", "before_sensitive", "after_sensitive",
                    "values", "planned_values", "prior_state", "output_changes"]:
            top = reduced()
            top[key] = {}
            self.rejects(r=top)
            nested = reduced([{"address": "a.b", "change": {"actions": ["create"], key: {"password": "x"}}}])
            # nested sensitive data is dropped by the reducer (only address/actions are kept),
            # but validate() on a hand-built envelope must reject it
            envelope = build()
            envelope["resource_changes"][0]["change"][key] = {"password": "x"}
            with self.assertRaises(module.EnvelopeError):
                module.validate(envelope)
            del nested

    def test_extra_keys_in_the_reduced_plan_are_rejected(self):
        self.rejects(r=reduced(extra="x"))
        r = reduced()
        r["planned_values"] = {}
        self.rejects(r=r)

    def test_nested_sensitive_data_is_rejected_not_silently_dropped(self):
        r = reduced([{
            "address": "a.b",
            "change": {"actions": ["update"], "before": {"secret": "x"}, "after": {"secret": "y"}},
        }])
        self.rejects(r=r)

    def test_oversize_body_rejected(self):
        # 500 addresses of 250 characters is over the canonical resource cap.
        big = [{"address": "r.%03d%s" % (i, "a" * 246), "change": {"actions": ["create"]}} for i in range(500)]
        self.rejects(r=reduced(big))


class CommandLineTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def run_cli(self, reduced_data, **kwargs):
        reduced_path = self.root / "reduced.json"
        reduced_path.write_text(json.dumps(reduced_data))
        out = self.root / "out" / "body.json"
        aud = self.root / "out" / "aud.txt"
        args = [
            sys.executable, str(SCRIPT),
            "--reduced", str(reduced_path),
            "--issue-id", kwargs.get("issue", "10001"),
            "--contract-revision", str(kwargs.get("revision", 3)),
            "--commit-sha", kwargs.get("sha", SHA),
            "--output", str(out),
            "--audience-output", str(aud),
        ]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=60)
        return proc, out, aud

    def test_writes_canonical_bytes_without_trailing_newline_and_audience(self):
        proc, out, aud = self.run_cli(reduced())
        self.assertEqual(proc.returncode, 0, proc.stderr)
        body = out.read_bytes()
        self.assertFalse(body.endswith(b"\n"))
        self.assertEqual(body.decode(), module.canonicalize(json.loads(body)))
        audience = aud.read_text()
        self.assertEqual(len(audience), 78)
        self.assertEqual(audience, module.expected_audience(json.loads(body)))
        self.assertIn("ENVELOPE_PASS", proc.stderr)

    def test_failure_prints_a_fixed_label_and_never_the_data(self):
        secret = "SENSITIVE-VALUE-123"
        proc, out, _ = self.run_cli(reduced(planFingerprint=secret))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("ENVELOPE_FAIL", proc.stderr)
        self.assertNotIn(secret, proc.stderr)
        self.assertNotIn(secret, proc.stdout)
        self.assertFalse(out.exists())

    def test_never_prints_the_envelope_body(self):
        proc, _, _ = self.run_cli(reduced())
        self.assertNotIn("terraform_data.approved_change", proc.stdout + proc.stderr)

    def test_invalid_json_input_fails_cleanly(self):
        path = self.root / "bad.json"
        path.write_text("not json")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--reduced", str(path), "--issue-id", "10001",
             "--contract-revision", "3", "--commit-sha", SHA,
             "--output", str(self.root / "o"), "--audience-output", str(self.root / "a")],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn("ENVELOPE_FAIL", proc.stderr)


class UnexpectedExtractorShapeTests(unittest.TestCase):
    """The builder must reject shapes extract-plan.py never emits, and must never
    emit a sensitive plan value, whatever the input contains."""

    SECRETS = ["SECRET-VALUE-AAA", "hunter2-BBB", "token-CCC"]

    def fails(self, data):
        with self.assertRaises(module.EnvelopeError):
            module.build(data, "10001", 3, SHA)

    def test_rejects_non_object_inputs(self):
        for data in [None, [], "x", 5, True]:
            self.fails(data)

    def test_rejects_unexpected_top_level_keys(self):
        for key in ["planned_values", "prior_state", "output_changes", "variables",
                    "configuration", "resource_drift", "applyable", "timestamp"]:
            data = reduced()
            data[key] = {"password": self.SECRETS[0]}
            self.fails(data)

    def test_rejects_resource_records_with_unexpected_keys(self):
        for key in ["previous_address", "deposed", "mode", "type", "name",
                    "provider_name", "index", "before", "after"]:
            item = {"address": "a.b", "change": {"actions": ["update"]}, key: self.SECRETS[1]}
            self.fails(reduced([item]))

    def test_rejects_change_objects_with_unexpected_keys(self):
        for key in ["before", "after", "after_unknown", "before_sensitive",
                    "after_sensitive", "importing", "replace_paths"]:
            item = {"address": "a.b", "change": {"actions": ["update"], key: {"v": self.SECRETS[2]}}}
            self.fails(reduced([item]))

    def test_rejects_wrong_container_types(self):
        for resources in [None, {}, "x", 5, [None], [[]], ["a.b"], [{"address": "a.b"}],
                          [{"change": {"actions": ["create"]}}],
                          [{"address": "a.b", "change": None}],
                          [{"address": "a.b", "change": []}],
                          [{"address": 5, "change": {"actions": ["create"]}}]]:
            # pass through the override: reduced(None) would fall back to a valid default
            self.fails(reduced(resource_changes=resources))

    def test_rejects_wrong_scalar_types(self):
        for overrides in [{"planFingerprint": 5}, {"planFingerprint": None},
                          {"terraformVersion": 1.9}, {"formatVersion": 1.2},
                          {"terraformVersion": ["1.9.8"]}]:
            self.fails(reduced(**overrides))

    def test_missing_required_fields_rejected(self):
        for key in ["planFingerprint", "terraformVersion", "formatVersion"]:
            data = reduced()
            del data[key]
            self.fails(data)
        data = reduced()
        del data["resource_changes"]
        self.fails(data)

    def test_secret_values_never_reach_the_envelope_or_the_digest(self):
        nested = {
            "address": "a.b",
            "change": {"actions": ["update"], "before": {"k": self.SECRETS[0]}, "after": {"k": self.SECRETS[1]}},
        }
        # the builder only ever reads address and actions: nested data never survives
        try:
            envelope = module.build(reduced([nested]), "10001", 3, SHA)
        except module.EnvelopeError:
            return  # rejecting is also safe
        text = module.canonicalize(envelope)
        for secret in self.SECRETS:
            self.assertNotIn(secret, text)
        self.assertEqual(envelope["resource_changes"], [{"address": "a.b", "change": {"actions": ["update"]}}])

    def test_secret_values_never_appear_in_cli_output_or_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = reduced([{"address": "a.b", "change": {"actions": ["update"], "after": {"k": self.SECRETS[2]}}}])
            bad["output_changes"] = {"o": {"value": self.SECRETS[0]}}
            path = root / "r.json"
            path.write_text(json.dumps(bad))
            out, aud = root / "body.json", root / "aud.txt"
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "--reduced", str(path), "--issue-id", "10001",
                 "--contract-revision", "3", "--commit-sha", SHA,
                 "--output", str(out), "--audience-output", str(aud)],
                capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 1)
            combined = proc.stdout + proc.stderr
            for secret in self.SECRETS:
                self.assertNotIn(secret, combined)
            self.assertFalse(out.exists())
            self.assertFalse(aud.exists())

    def test_extractor_rejections_stay_rejected_end_to_end(self):
        """Inputs extract-plan.py refuses never reach a builder-accepted envelope."""
        extract_spec = importlib.util.spec_from_file_location("extract_plan", ROOT / "scripts" / "extract-plan.py")
        extract = importlib.util.module_from_spec(extract_spec)
        extract_spec.loader.exec_module(extract)
        base = {
            "format_version": "1.2", "terraform_version": "1.17.3",
            "planned_values": {"root_module": {}},
            "resource_changes": [{"address": "a.x", "change": {"actions": ["create"]}}],
        }
        cases = {
            "errored": {**base, "errored": True},
            "drift": {**base, "resource_drift": [{"address": "a.x"}]},
            "outputs": {**base, "output_changes": {"o": {"actions": ["create"]}}},
            "moved": {**base, "resource_changes": [{"address": "a.x", "previous_address": "a.y", "change": {"actions": ["update"]}}]},
            "import": {**base, "resource_changes": [{"address": "a.x", "change": {"actions": ["create"], "importing": {"id": "x"}}}]},
            "empty": {**base, "resource_changes": []},
        }
        for name, doc in cases.items():
            with tempfile.TemporaryDirectory() as tmp:
                plan, js = Path(tmp) / "p.tfplan", Path(tmp) / "p.json"
                plan.write_bytes(b"synthetic")
                js.write_text(json.dumps(doc))
                with self.assertRaises((ValueError, TypeError), msg=name):
                    module.build(extract.extract(plan, js), "10001", 3, SHA)


class ExtractorCompatibilityTests(unittest.TestCase):
    """The builder accepts exactly what extract-plan.py emits."""

    def test_extractor_output_builds(self):
        extract_spec = importlib.util.spec_from_file_location("extract_plan", ROOT / "scripts" / "extract-plan.py")
        extract = importlib.util.module_from_spec(extract_spec)
        extract_spec.loader.exec_module(extract)
        with tempfile.TemporaryDirectory() as tmp:
            plan = Path(tmp) / "p.tfplan"
            doc = Path(tmp) / "p.json"
            plan.write_bytes(b"synthetic-plan")
            doc.write_text(json.dumps({
                "format_version": "1.2",
                "terraform_version": "1.17.3",
                "planned_values": {"root_module": {}},
                "resource_changes": [
                    {"address": "b.x", "change": {"actions": ["update"], "before": {"s": 1}, "after": {"s": 2}}},
                    {"address": "a.x", "change": {"actions": ["create"]}},
                ],
            }))
            extracted = extract.extract(plan, doc)
        envelope = module.build(extracted, "10001", 3, SHA)
        self.assertEqual([r["address"] for r in envelope["resource_changes"]], ["a.x", "b.x"])
        self.assertEqual(envelope["planFingerprint"], hashlib.sha256(b"synthetic-plan").hexdigest())
        self.assertNotIn("before", module.canonicalize(envelope))


if __name__ == "__main__":
    unittest.main()
