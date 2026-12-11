#!/usr/bin/env python3
"""Extract restricted Terraform plan metadata for Plan of Record."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ACTIONS = {
    ("no-op",), ("create",), ("read",),
    ("update",), ("delete",),
    ("delete", "create"), ("create", "delete"),
}

def extract(plan_file: Path, json_file: Path):
    document = json.loads(json_file.read_text())

    if not isinstance(document, dict):
        raise ValueError("Invalid Terraform document")

    version = document.get("format_version")
    if not isinstance(version, str) or not re.fullmatch(r"1\.\d+", version):
        raise ValueError("Unsupported Terraform JSON format version")

    if not isinstance(document.get("planned_values"), dict):
        raise ValueError("Missing planned_values: not a complete plan")

    changes = document.get("resource_changes")
    if not isinstance(changes, list):
        raise ValueError("Missing resource_changes")

    if document.get("errored") is True:
        raise ValueError("Errored Terraform plan")

    if document.get("resource_drift"):
        raise ValueError("Resource drift requires separate review")

    if document.get("output_changes"):
        for change in document["output_changes"].values():
            if not isinstance(change, dict):
                raise ValueError("Malformed output change")
            if change.get("actions") != ["no-op"]:
                raise ValueError("Output changes require separate review")

    seen = set()
    reduced = []

    for item in changes:
        if not isinstance(item, dict):
            raise ValueError("Malformed resource record")

        address = item.get("address")
        change = item.get("change")

        if not isinstance(address, str) or not address.strip():
            raise ValueError("Missing resource address")

        if address in seen:
            raise ValueError("Duplicate resource address")
        seen.add(address)

        if not isinstance(change, dict):
            raise ValueError("Missing resource change")

        actions = change.get("actions")
        if not isinstance(actions, list) or tuple(actions) not in ACTIONS:
            raise ValueError("Unsupported action sequence")

        if any(key in item for key in ("previous_address", "deposed")):
            raise ValueError("Move or deposed instance requires review")

        if "importing" in change:
            raise ValueError("Import requires separate review")

        reduced.append({
            "address": address,
            "change": {"actions": actions},
        })

    if not reduced:
        raise ValueError("Empty resource change list")

    return {
        "terraformVersion": document.get("terraform_version"),
        "formatVersion": version,
        "planFingerprint": hashlib.sha256(
            plan_file.read_bytes()
        ).hexdigest(),
        "resource_changes": reduced,
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--json", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    try:
        result = extract(args.plan, args.json)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n")
        print(
            f"EXTRACTION_PASS: {len(result['resource_changes'])} resource records",
            file=sys.stderr,
        )
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"EXTRACTION_FAIL: {exc}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
