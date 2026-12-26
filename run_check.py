"""Run the reference checker for the action and write its report. Standard library only.

Reads VAULT, EXCLUDE, CHECK_REV and LEVEL from the environment. Writes the JSON report and the
Markdown summary to RUNNER_TEMP, never into the vault, and sets the outputs of the step.
It fails only when the checker gives no report or LEVEL is not valid; the verdict is a later step.

The level (spec 2.2 §10.2) is the one the vault declares in its meta note (`mosaix_level: lite`),
unless LEVEL sets it. A vault that passes at the Lite level is "Mosaix 2.2 Lite conformant": the
summary never calls it "conformant" alone.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

CHECKER = Path(__file__).resolve().with_name("audit_reference.py")
LIMITS = (("errors", "Errors", 50), ("warnings", "Warnings", 20))
LEVELS = ("full", "lite")
# where the level comes from, in the words of the action (the checker says flag, declared, default)
SOURCES = {"flag": "input", "declared": "declared", "default": "default"}


def append(variable: str, text: str) -> None:
    with open(os.environ[variable], "a", encoding="utf-8", newline="\n") as f:
        f.write(text)


def level_of(report: dict) -> tuple[str, str]:
    """(level, where it comes from), e.g. ("lite", "declared")."""
    level_from = report.get("level_from", "default")
    return report.get("level", "full"), SOURCES.get(level_from, level_from)


def verdict(report: dict) -> str:
    lite = level_of(report)[0] == "lite"
    return ("" if report["conformant"] else "NOT ") + ("LITE CONFORMANT" if lite else "CONFORMANT")


def lite_claim(report: dict, markdown: bool = False) -> str:
    """What a pass at the Lite level means, in one paragraph (summary and notice).

    The claim "Mosaix 2.2 Lite conformant" is for a vault checked with the 2.x rules (§10.2): a vault
    that declares 1.x passes at the level asked, but the claim does not apply to it.
    """
    bold = "**" if markdown else ""
    demoted = report.get("demoted", 0)
    if not str(report.get("target", "2")).startswith("2"):
        text = (f"The vault passes at the Lite level asked, but it declares mosaix {report.get('mosaix', '1.x')} "
                "and is checked with the 1.x rules, so the Mosaix 2.2 Lite claim does not apply.")
        return text + (f" {demoted} error(s) are reported as warnings." if demoted else "")
    text = f"The vault is {bold}Mosaix 2.2 Lite conformant{bold}."
    if report.get("errors_at_full_level"):
        return text + f" {demoted} error(s) of the full level are reported as warnings; full conformance is the target."
    if report.get("level_from") == "declared":
        return text + " It meets the full level: remove `mosaix_level` from the meta note to claim Mosaix 2.2 conformant."
    return text + " It also meets the full level: run without `level: lite` to check it as Mosaix 2.2 conformant."


def warning_lines(report: dict, lite: bool) -> list[str]:
    """The warnings of the summary. At the Lite level each carries its code, so the errors of the full
    level reported as warnings (E codes) stand apart from the ordinary warnings (§10.2)."""
    if lite:
        coded = [f"{f['code']} {f['message']}" for f in report.get("findings", []) if f.get("severity") == "warning"]
        if len(coded) == len(report["warnings"]):
            return coded
    return report["warnings"]


def summary(report: dict) -> str:
    level, source = level_of(report)
    lite, ok = level == "lite", report["conformant"]
    icon = "✅" if ok else "❌"
    if lite:
        lines = [f"## {icon} Mosaix check, level lite ({source}): {verdict(report)}", ""]
    else:
        lines = [f"## {icon} Mosaix conformance check", ""]
    lines += [
        "| Metric | Value |", "|--------|-------|",
        f"| Notes | {report.get('notes', 0)} |",
        f"| Errors | {len(report['errors'])} |",
        f"| Warnings | {len(report['warnings'])} |",
    ]
    if lite:
        lines += [f"| Errors reported as warnings | {report.get('demoted', 0)} |",
                  f"| Level | lite ({source}) |",
                  f"| Lite conformant | {'yes' if ok else 'no'} |", ""]
        if ok:
            lines.append(lite_claim(report, markdown=True))
        else:
            lines.append(f"The vault is not Lite conformant: {len(report['errors'])} error(s) remain at the Lite level.")
        lines.append("")
    else:
        lines += [f"| Level | full ({source}) |",
                  f"| Conformant | {'yes' if ok else 'no'} |", ""]
    notices = [f["message"] for f in report.get("findings", []) if f.get("code") == "I010"]
    if notices:  # a mosaix_level that was not applied (§10.2)
        lines += ["### Notices", ""] + [f"- `` {m} ``" for m in notices] + [""]
    for key, title, limit in LIMITS:
        found = warning_lines(report, lite) if key == "warnings" else report[key]
        if found:
            lines += [f"### {title}" + (f" (first {limit})" if len(found) > limit else ""), ""]
            # double backticks: a message can quote a key in single ones
            lines += [f"- `` {m} ``" for m in found[:limit]]
            lines += [f"- … and {len(found) - limit} more"] if len(found) > limit else []
            if key == "warnings" and lite and report.get("demoted"):
                lines += ["", "Codes that start with E are errors of the full level, reported as warnings at the Lite level."]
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
    if level := os.environ.get("LEVEL", "").strip().lower():
        if level not in LEVELS:
            print(f"::error::Unknown level {level!r}: use full or lite, or leave it empty for the declared level.")
            return 1
        options.append(f"--level={level}")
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
    for f in report.get("findings", []):
        if f.get("code") == "I010":
            print(f"notice: {f['message']}")
    level, source = level_of(report)
    print(f"notes: {report.get('notes', 0)}  errors: {len(report['errors'])}  "
          f"warnings: {len(report['warnings'])}  level: {level} ({source})  "
          + (verdict(report) if level == "lite" else f"conformant: {report['conformant']}"))

    out = Path(tempfile.mkdtemp(prefix="mosaix-", dir=os.environ.get("RUNNER_TEMP")))
    (out / "report.json").write_text(run.stdout, encoding="utf-8")
    text = summary(report)
    (out / "summary.md").write_text(text, encoding="utf-8")
    append("GITHUB_STEP_SUMMARY", text + "\n")
    append("GITHUB_OUTPUT",
           f"conformant={str(report['conformant']).lower()}\nerrors={len(report['errors'])}\n"
           f"warnings={len(report['warnings'])}\nreport={out / 'report.json'}\nsummary={out / 'summary.md'}\n"
           f"level={level}\nlevel-from={report.get('level_from', 'default')}\n"
           f"demoted={report.get('demoted', 0)}\nverdict={verdict(report)}\n"
           # for the Verdict step only: not an output of the action
           + (f"lite-claim={lite_claim(report)}\n" if level == "lite" and report["conformant"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
