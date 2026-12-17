#!/usr/bin/env python3
"""Build the canonical M4 evidence envelope from extract-plan.py output.

Reads the reduced plan written by extract-plan.py, adds issueId,
contractRevision and commitSha, validates it against the SAME strict rules as the
server (forge-app/src/policy/evidenceEnvelope.mjs), and writes the canonical
bytes. The token audience is `por:v1:` + the envelope digest, so the signature
binds every byte.

Never reads a Terraform plan body: only the already-reduced extractor output.
Never prints the envelope body, a token or any credential.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

MAX_BODY_BYTES = 163840
MAX_RESOURCES = 500
MAX_ADDRESS_LENGTH = 512
MAX_DEPTH = 6
MAX_RESOURCE_BYTES = 122880
MAX_REVISION = 2147483647
AUDIENCE_PREFIX = "por:v1:"
DIGEST_PREFIX = "sha256:"

ISSUE_ID = re.compile(r"^[1-9][0-9]{0,19}$")
SHA40 = re.compile(r"^[0-9a-f]{40}$")
SHA64 = re.compile(r"^[0-9a-f]{64}$")
TF_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]{1,16})?$")
FORMAT_VERSION = re.compile(r"^[0-9]+\.[0-9]+$")
ADDRESS = re.compile(r'^[A-Za-z0-9_.\-\[\]"/:=,]{1,512}$')
PRINTABLE = re.compile(r"^[\x20-\x7e]*$")

ALLOWED_SEQUENCES = {
    ("no-op",), ("create",), ("read",), ("update",), ("delete",),
    ("forget",), ("delete", "create"), ("create", "delete"),
}

SENSITIVE_KEYS = {
    "before", "after", "after_unknown", "before_sensitive", "after_sensitive",
    "values", "planned_values", "prior_state", "output_changes",
}

TOP_KEYS = (
    "commitSha", "contractRevision", "formatVersion", "issueId",
    "planFingerprint", "resource_changes", "schemaVersion", "terraformVersion",
)


class EnvelopeError(ValueError):
    """Raised with a fixed label; never includes request data."""


def _json_string(text: str) -> str:
    # Printable ASCII only (validated first), so only \" and \\ need escaping.
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _byte_key(address: str) -> bytes:
    return address.encode("utf-8")


def canonicalize(envelope: dict) -> str:
    """Canonical JSON text: fixed key order, no whitespace, sorted resources."""
    resources = sorted(envelope["resource_changes"], key=lambda r: _byte_key(r["address"]))
    rendered = []
    for resource in resources:
        actions = ",".join(_json_string(a) for a in resource["change"]["actions"])
        rendered.append(
            '{"address":%s,"change":{"actions":[%s]}}'
            % (_json_string(resource["address"]), actions)
        )
    return (
        "{"
        + '"commitSha":%s,' % _json_string(envelope["commitSha"])
        + '"contractRevision":%d,' % envelope["contractRevision"]
        + '"formatVersion":%s,' % _json_string(envelope["formatVersion"])
        + '"issueId":%s,' % _json_string(envelope["issueId"])
        + '"planFingerprint":%s,' % _json_string(envelope["planFingerprint"])
        + '"resource_changes":[%s],' % ",".join(rendered)
        + '"schemaVersion":%d,' % envelope["schemaVersion"]
        + '"terraformVersion":%s' % _json_string(envelope["terraformVersion"])
        + "}"
    )


def envelope_digest(envelope: dict) -> str:
    return DIGEST_PREFIX + hashlib.sha256(canonicalize(envelope).encode("utf-8")).hexdigest()


def expected_audience(envelope: dict) -> str:
    return AUDIENCE_PREFIX + envelope_digest(envelope)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _depth(value, depth: int = 1) -> int:
    if depth > MAX_DEPTH:
        return depth
    if isinstance(value, list):
        return max([depth] + [_depth(v, depth + 1) for v in value])
    if isinstance(value, dict):
        return max([depth] + [_depth(v, depth + 1) for v in value.values()])
    return depth


def _has_sensitive_key(value) -> bool:
    if isinstance(value, list):
        return any(_has_sensitive_key(v) for v in value)
    if isinstance(value, dict):
        return any(k in SENSITIVE_KEYS or _has_sensitive_key(v) for k, v in value.items())
    return False


def _all_printable(value) -> bool:
    if isinstance(value, str):
        return bool(PRINTABLE.match(value))
    if isinstance(value, list):
        return all(_all_printable(v) for v in value)
    if isinstance(value, dict):
        return all(_all_printable(k) and _all_printable(v) for k, v in value.items())
    return True


def validate(envelope: dict) -> dict:
    """Apply the server's strict rules. Raises EnvelopeError with a fixed label."""
    if not isinstance(envelope, dict):
        raise EnvelopeError("envelope must be an object")
    if _has_sensitive_key(envelope):
        raise EnvelopeError("sensitive key present")
    if _depth(envelope) > MAX_DEPTH:
        raise EnvelopeError("too deep")
    if not _all_printable(envelope):
        raise EnvelopeError("non-printable or non-ASCII text")
    if sorted(envelope.keys()) != sorted(TOP_KEYS):
        raise EnvelopeError("unexpected or missing top-level keys")

    if envelope["schemaVersion"] != 1 or not _is_int(envelope["schemaVersion"]):
        raise EnvelopeError("schemaVersion")
    if not isinstance(envelope["issueId"], str) or not ISSUE_ID.match(envelope["issueId"]):
        raise EnvelopeError("issueId")
    revision = envelope["contractRevision"]
    if not _is_int(revision) or revision < 1 or revision > MAX_REVISION:
        raise EnvelopeError("contractRevision")
    if not isinstance(envelope["planFingerprint"], str) or not SHA64.match(envelope["planFingerprint"]):
        raise EnvelopeError("planFingerprint")
    if not isinstance(envelope["commitSha"], str) or not SHA40.match(envelope["commitSha"]):
        raise EnvelopeError("commitSha")
    tf = envelope["terraformVersion"]
    if not isinstance(tf, str) or len(tf) > 32 or not TF_VERSION.match(tf):
        raise EnvelopeError("terraformVersion")
    fv = envelope["formatVersion"]
    if not isinstance(fv, str) or len(fv) > 16 or not FORMAT_VERSION.match(fv):
        raise EnvelopeError("formatVersion")

    resources = envelope["resource_changes"]
    if not isinstance(resources, list) or not 1 <= len(resources) <= MAX_RESOURCES:
        raise EnvelopeError("resource_changes size")
    seen = set()
    for item in resources:
        if not isinstance(item, dict) or sorted(item.keys()) != ["address", "change"]:
            raise EnvelopeError("resource keys")
        address = item["address"]
        if (
            not isinstance(address, str)
            or len(address) > MAX_ADDRESS_LENGTH
            or not ADDRESS.match(address)
        ):
            raise EnvelopeError("address")
        change = item["change"]
        if not isinstance(change, dict) or list(change.keys()) != ["actions"]:
            raise EnvelopeError("change keys")
        actions = change["actions"]
        if (
            not isinstance(actions, list)
            or not all(isinstance(a, str) for a in actions)
            or tuple(actions) not in ALLOWED_SEQUENCES
        ):
            raise EnvelopeError("action sequence")
        if address in seen:
            raise EnvelopeError("duplicate address")
        seen.add(address)

    return envelope


def build(reduced: dict, issue_id: str, contract_revision: int, commit_sha: str) -> dict:
    """Combine extract-plan.py output with the three CI-supplied fields."""
    if not isinstance(reduced, dict):
        raise EnvelopeError("reduced plan must be an object")
    allowed = {"terraformVersion", "formatVersion", "planFingerprint", "resource_changes"}
    if set(reduced.keys()) - allowed:
        # extract-plan.py emits exactly these four; anything else is not reduced.
        raise EnvelopeError("reduced plan has unexpected keys")
    if set(reduced.keys()) != allowed:
        raise EnvelopeError("reduced plan is missing keys")
    resources = reduced["resource_changes"]
    if not isinstance(resources, list):
        raise EnvelopeError("resource_changes")
    # extract-plan.py emits exactly {address, change: {actions}} per resource.
    # Anything else is rejected, never silently dropped, so a sensitive value can
    # neither reach the envelope nor be hidden by the reduction.
    for item in resources:
        if not isinstance(item, dict) or set(item.keys()) != {"address", "change"}:
            raise EnvelopeError("unexpected resource record shape")
        if not isinstance(item["address"], str):
            raise EnvelopeError("address")
        change = item["change"]
        if not isinstance(change, dict) or set(change.keys()) != {"actions"}:
            raise EnvelopeError("unexpected change shape")
    ordered = sorted(
        ({"address": r["address"], "change": {"actions": r["change"]["actions"]}} for r in resources),
        key=lambda r: _byte_key(r["address"]),
    )
    envelope = {
        "schemaVersion": 1,
        "issueId": issue_id,
        "contractRevision": contract_revision,
        "planFingerprint": reduced.get("planFingerprint"),
        "terraformVersion": reduced.get("terraformVersion"),
        "formatVersion": reduced.get("formatVersion"),
        "commitSha": commit_sha,
        "resource_changes": ordered,
    }
    validate(envelope)
    body = canonicalize(envelope)
    if len(body.encode("utf-8")) > MAX_BODY_BYTES:
        raise EnvelopeError("body too large")
    if len(json.dumps(envelope["resource_changes"], separators=(",", ":")).encode("utf-8")) > MAX_RESOURCE_BYTES:
        raise EnvelopeError("resource_changes too large")
    return envelope


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--reduced", required=True, type=Path, help="extract-plan.py output")
    parser.add_argument("--issue-id", required=True)
    parser.add_argument("--contract-revision", required=True, type=int)
    parser.add_argument("--commit-sha", required=True)
    parser.add_argument("--output", required=True, type=Path, help="canonical body file")
    parser.add_argument("--audience-output", required=True, type=Path, help="audience text file")
    args = parser.parse_args()

    try:
        reduced = json.loads(args.reduced.read_text())
        envelope = build(reduced, args.issue_id, args.contract_revision, args.commit_sha)
        body = canonicalize(envelope)
        audience = expected_audience(envelope)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        # newline='' / bytes so no trailing newline is added: body must equal canonical bytes.
        args.output.write_bytes(body.encode("utf-8"))
        args.audience_output.write_bytes(audience.encode("utf-8"))
        print(
            f"ENVELOPE_PASS: {len(envelope['resource_changes'])} resource records",
            file=sys.stderr,
        )
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        # Fixed label only: never echo request data.
        label = str(exc) if isinstance(exc, EnvelopeError) else type(exc).__name__
        print(f"ENVELOPE_FAIL: {label}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
