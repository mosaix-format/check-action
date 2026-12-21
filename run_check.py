"""Run the reference checker for the action and write its report. Standard library only.

Reads VAULT, EXCLUDE and CHECK_REV from the environment. Writes the JSON report and the
Markdown summary to RUNNER_TEMP, never into the vault, and sets the outputs of the step.
It fails only when the checker gives no report; the verdict is a later step.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

CHECKER = Path(__file__).resolve().with_name("audit_reference.py")
LIMITS = (("errors", "Errors", 50), ("warnings", "Warnings", 20))


def append(variable: str, text: str) -> None:
    with open(os.environ[variable], "a", encoding="utf-8", newline="\n") as f:
        f.write(text)


def summary(report: dict) -> str:
    lines = [
        f"## {'✅' if report['conformant'] else '❌'} Mosaix conformance check", "",
        "| Metric | Value |", "|--------|-------|",
        f"| Notes | {report.get('notes', 0)} |",
        f"| Errors | {len(report['errors'])} |",
        f"| Warnings | {len(report['warnings'])} |",
        f"| Conformant | {'yes' if report['conformant'] else 'no'} |", "",
    ]
    for key, title, limit in LIMITS:
        found = report[key]
        if found:
            lines += [f"### {title}" + (f" (first {limit})" if len(found) > limit else ""), ""]
            # double backticks: a message can quote a key in single ones
            lines += [f"- `` {m} ``" for m in found[:limit]]
            lines += [f"- … and {len(found) - limit} more"] if len(found) > limit else []
            lines.append("")
    return "\n".join(lines)


def main() -> int:
    vault = os.environ.get("VAULT") or "."
    if not Path(vault).is_dir():
        print(f"::error::Vault directory not found: {vault}")
        return 1
    options = []
    if os.environ.get("CHECK_REV") == "true":
        options.append("--check-rev")
    if exclude := os.environ.get("EXCLUDE", "").strip():
        options.append(f"--exclude={exclude}")
    run = subprocess.run([sys.executable, str(CHECKER), vault, "--json", *options],
                         capture_output=True, encoding="utf-8",
                         env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    try:
        report = json.loads(run.stdout)
    except ValueError:
        print(run.stdout + run.stderr)
        print("::error::The checker gave no report.")
        return 1

    for key, title, _ in LIMITS:
        for message in report[key]:
            print(f"{title[:-1].lower()}: {message}")
    print(f"notes: {report.get('notes', 0)}  errors: {len(report['errors'])}  "
          f"warnings: {len(report['warnings'])}  conformant: {report['conformant']}")

    out = Path(tempfile.mkdtemp(prefix="mosaix-", dir=os.environ.get("RUNNER_TEMP")))
    (out / "report.json").write_text(run.stdout, encoding="utf-8")
    text = summary(report)
    (out / "summary.md").write_text(text, encoding="utf-8")
    append("GITHUB_STEP_SUMMARY", text + "\n")
    append("GITHUB_OUTPUT",
           f"conformant={str(report['conformant']).lower()}\nerrors={len(report['errors'])}\n"
           f"warnings={len(report['warnings'])}\nreport={out / 'report.json'}\nsummary={out / 'summary.md'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
