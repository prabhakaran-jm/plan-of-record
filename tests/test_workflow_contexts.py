"""Static checks of .github/workflows/plan-evidence.yml.

GitHub rejects a workflow before creating any job when an expression uses a context
that is not available at that key (for example `runner.*` in job-level `env`). Local
runs of the step bodies cannot catch this, so these tests check every `${{ }}`
expression against GitHub's documented context-availability table.

Standard library only: the workflow is scanned line by line using its indentation,
which is fixed by this repository's style (2-space YAML).
"""

import re
import unittest
from pathlib import Path

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/plan-evidence.yml"

# GitHub "Contexts reference", "Context availability" table, for the keys this
# workflow uses. Anything not listed is treated as having no contexts.
ALLOWED = {
    "concurrency": {"github", "inputs", "vars"},
    "env": {"github", "secrets", "inputs", "vars"},
    "jobs.env": {"github", "needs", "strategy", "matrix", "vars", "secrets", "inputs"},
    "jobs.if": {"github", "needs", "vars", "inputs"},
    "jobs.name": {"github", "needs", "strategy", "matrix", "vars", "inputs"},
    "jobs.runs-on": {"github", "needs", "strategy", "matrix", "vars", "inputs"},
    "jobs.timeout-minutes": {"github", "needs", "strategy", "matrix", "vars", "inputs"},
    "jobs.concurrency": {"github", "needs", "strategy", "matrix", "inputs", "vars"},
    "jobs.steps.if": {"github", "needs", "strategy", "matrix", "job", "runner", "env", "vars", "steps", "inputs"},
    "jobs.steps.env": {"github", "needs", "strategy", "matrix", "job", "runner", "env", "vars", "secrets", "steps", "inputs"},
    "jobs.steps.with": {"github", "needs", "strategy", "matrix", "job", "runner", "env", "vars", "secrets", "steps", "inputs"},
    "jobs.steps.run": {"github", "needs", "strategy", "matrix", "job", "runner", "env", "vars", "secrets", "steps", "inputs"},
    "jobs.steps.name": {"github", "needs", "strategy", "matrix", "job", "runner", "env", "vars", "secrets", "steps", "inputs"},
}
# Status functions allowed in an `if`; they look like contexts to the scanner.
FUNCTIONS = {"always", "success", "failure", "cancelled", "contains", "startsWith",
             "endsWith", "format", "join", "toJSON", "fromJSON", "hashFiles"}

EXPR = re.compile(r"\$\{\{(.*?)\}\}")
IDENT = re.compile(r"(?<![\w.'\"-])([A-Za-z_][\w-]*)(?=\s*[.(\[])")


def key_path(lines, index):
    """Return the workflow key (as used in ALLOWED) that owns line `index`."""
    line = lines[index]
    indent = len(line) - len(line.lstrip())
    chain = []
    for j in range(index, -1, -1):
        text = lines[j]
        if not text.strip() or text.lstrip().startswith("#"):
            continue
        ind = len(text) - len(text.lstrip())
        if j == index or ind < indent:
            m = re.match(r"\s*(?:- )?([A-Za-z_][\w-]*):", text)
            if m:
                chain.append((ind, m.group(1)))
            indent = min(indent, ind)
            if ind == 0:
                break
    chain.reverse()
    names = [name for _, name in chain]
    # Map the concrete path to the table's generic key.
    if names[:1] == ["jobs"] and len(names) >= 3:
        rest = names[2:]
        if rest[0] == "steps":
            for field in ("if", "env", "with", "run", "name"):
                if field in rest[1:]:
                    return f"jobs.steps.{field}"
            return "jobs.steps"
        return f"jobs.{rest[0]}"
    return names[0] if names else ""


def expressions():
    lines = WORKFLOW.read_text().splitlines()
    found = []
    for i, line in enumerate(lines):
        if line.lstrip().startswith("#"):
            continue
        for m in EXPR.finditer(line):
            found.append((i + 1, key_path(lines, i), m.group(1).strip()))
        # A job-level `if: >-` folded block holds bare expressions on following lines.
    return lines, found


def contexts_in(expression):
    names = set(IDENT.findall(re.sub(r"'[^']*'", "''", expression)))
    return {n for n in names if n not in FUNCTIONS}


class WorkflowContextTests(unittest.TestCase):
    def test_every_expression_uses_only_contexts_available_at_its_key(self):
        _, found = expressions()
        self.assertTrue(found, "no expressions found: scanner broken")
        problems = []
        for line_no, key, expr in found:
            allowed = ALLOWED.get(key)
            if allowed is None:
                problems.append(f"line {line_no}: no context table entry for key {key!r}")
                continue
            bad = contexts_in(expr) - allowed
            if bad:
                problems.append(f"line {line_no}: {key} uses {sorted(bad)}")
        self.assertEqual(problems, [])

    def test_job_level_if_block_uses_only_allowed_contexts(self):
        text = WORKFLOW.read_text()
        m = re.search(r"\n    if: >-\n((?:      .*\n)+)", text)
        self.assertIsNotNone(m, "job-level if block not found")
        bad = contexts_in(m.group(1)) - ALLOWED["jobs.if"]
        self.assertEqual(bad, set())

    def test_no_runner_context_outside_steps(self):
        lines, found = expressions()
        for line_no, key, expr in found:
            if "runner" in contexts_in(expr):
                self.assertTrue(key.startswith("jobs.steps."), f"line {line_no}: runner.* at {key}")

    def test_job_level_env_has_no_expressions_using_runner_job_or_env(self):
        _, found = expressions()
        for line_no, key, expr in found:
            if key in ("jobs.env", "env"):
                self.assertFalse(contexts_in(expr) & {"runner", "job", "env", "steps"}, f"line {line_no}")

    def test_regression_the_invalid_line_is_gone(self):
        self.assertFalse("${{ runner.temp }}" in WORKFLOW.read_text(), "runner.temp expression is back")

    def test_scanner_detects_the_original_failure(self):
        # The exact construct GitHub rejected must be classified as jobs.env and fail.
        sample = [
            "jobs:",
            "  plan-evidence:",
            "    env:",
            "      POR_WORK: ${{ runner.temp }}/por-evidence",
        ]
        self.assertEqual(key_path(sample, 3), "jobs.env")
        self.assertIn("runner", contexts_in("runner.temp") - ALLOWED["jobs.env"])

    def test_work_directory_is_exported_once_before_any_step_uses_it(self):
        text = WORKFLOW.read_text()
        first_step = text.index("    steps:\n")
        init = text.index('echo "POR_WORK=$RUNNER_TEMP/por-evidence" >> "$GITHUB_ENV"')
        first_use = text.index('"$POR_WORK', init)
        self.assertLess(first_step, init)
        self.assertLess(init, first_use)
        self.assertEqual(text.count(">> \"$GITHUB_ENV\""), 1)
        # Cleanup works even if initialisation never ran.
        self.assertIn('rm -rf "${POR_WORK:-$RUNNER_TEMP/por-evidence}"', text)


if __name__ == "__main__":
    unittest.main()
