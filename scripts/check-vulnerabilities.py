#!/usr/bin/env python3
"""Fail if dotnet list package reports any High or Critical NuGet vulnerability.

Uses the JSON output of `dotnet list <solution> package --vulnerable --include-transitive --format json`.
Also fails when the command itself fails or produces unparseable output, so it cannot report a false green.
"""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOLUTION = "WebBotAuth.sln"
SEVERITY = {"low": 0, "moderate": 1, "high": 2, "critical": 3}


def level(value: object) -> int:
    if isinstance(value, bool):
        return 3
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip().lower()
    if text.isdigit():
        return int(text)
    return SEVERITY.get(text, 3)  # unknown severity -> fail safe


def main() -> int:
    command = [
        "dotnet",
        "list",
        SOLUTION,
        "package",
        "--vulnerable",
        "--include-transitive",
        "--format",
        "json",
    ]
    proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout)
        sys.stderr.write(proc.stderr)
        print(f"dotnet list failed with exit code {proc.returncode}", file=sys.stderr)
        return proc.returncode or 1

    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        print(proc.stdout)
        print(f"Could not parse dotnet list JSON output: {exc}", file=sys.stderr)
        return 2

    findings: list[tuple[str, str, str]] = []

    def walk(node: object, project: str = "", package: str = "") -> None:
        if isinstance(node, dict):
            if isinstance(node.get("path"), str):
                project = node["path"]
            if "vulnerabilities" in node:
                package_id = str(node.get("id", node.get("name", "")))
                resolved = str(node.get("resolvedVersion", ""))
                label = (package_id + " " + resolved).strip()
                for vuln in node.get("vulnerabilities") or []:
                    if isinstance(vuln, dict):
                        severity = vuln.get("severity", "unknown")
                        advisory = str(vuln.get("advisoryurl", "unknown advisory"))
                    else:
                        severity = vuln
                        advisory = "unknown advisory"
                    if level(severity) >= 2:
                        findings.append((project, label, f"{severity} {advisory}"))
            for value in node.values():
                walk(value, project, package)
        elif isinstance(node, list):
            for item in node:
                walk(item, project, package)

    walk(data)

    if findings:
        for project, package, detail in findings:
            print(f"VULNERABLE [{detail}] {package} in {project or 'unknown project'}", file=sys.stderr)
        return 1

    print("No high or critical NuGet vulnerabilities found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
