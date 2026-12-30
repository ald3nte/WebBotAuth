#!/usr/bin/env python3
"""Extract GitHub Release notes for a version from CHANGELOG.md.

The section must be an exact `## [<version>]` heading (so `1.1.0` never
matches `1.1.0-preview.1` and `[Unreleased]` is never accepted), copied up to
the next `## [` heading or end of file, and must not be empty. When the
section is last in the file, trailing Markdown link-reference definition lines
(such as `[Unreleased]: ...`) are stripped from the body. A footer with NuGet
links, the SBOM filename and the attestation verification command is appended.
Stdlib only.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

REPOSITORY = "ald3nte/WebBotAuth"
PACKAGES = ("WebBotAuth", "WebBotAuth.HttpClient", "WebBotAuth.AspNetCore")
WORKFLOW = f"{REPOSITORY}/.github/workflows/release.yml"
LINK_REFERENCE_DEFINITION = re.compile(r"^\[[^\]]+\]:\s*\S.*$")


def fail(message: str) -> int:
    print(message, file=sys.stderr)
    return 1


def strip_trailing_link_reference_definitions(lines: list[str]) -> list[str]:
    """Remove only a trailing block of Markdown link-reference definitions."""
    end = len(lines)
    while True:
        while end > 0 and not lines[end - 1].strip():
            end -= 1
        if end > 0 and LINK_REFERENCE_DEFINITION.match(lines[end - 1]):
            end -= 1
            continue
        break

    return lines[:end]


def extract_section(text: str, version: str) -> str | None:
    heading = re.compile(r"^## \[" + re.escape(version) + r"\](?:\s|$)")
    lines = text.splitlines()
    start = None
    for index, line in enumerate(lines):
        if heading.match(line):
            start = index
            break

    if start is None:
        return None

    body: list[str] = []
    is_last_section = True
    for line in lines[start + 1 :]:
        if line.startswith("## ["):
            is_last_section = False
            break
        body.append(line)

    if is_last_section:
        body = strip_trailing_link_reference_definitions(body)

    while body and not body[0].strip():
        body.pop(0)
    while body and not body[-1].strip():
        body.pop()

    return "\n".join(body)


def build_footer(version: str) -> str:
    nuget_links = "\n".join(
        f"- [{package} {version}](https://www.nuget.org/packages/{package}/{version})"
        for package in PACKAGES
    )
    sbom_name = f"webbotauth-{version}.cdx.json"
    verify_package = f"WebBotAuth.{version}.nupkg"
    return (
        "---\n\n"
        "### Packages\n\n"
        f"{nuget_links}\n\n"
        "### Release integrity\n\n"
        f"- Software inventory (SBOM): `{sbom_name}` (CycloneDX 1.6 JSON)\n"
        "- Checksums: `SHA256SUMS.txt`\n"
        "- Build provenance: GitHub Actions build provenance attestation for the\n"
        "  `.nupkg` and `.snupkg` assets (stored in the GitHub attestation store,\n"
        "  not inside the packages)\n\n"
        "Verify a downloaded package:\n\n"
        "```bash\n"
        f"gh attestation verify {verify_package} \\\n"
        f"  --repo {REPOSITORY} \\\n"
        f"  --signer-workflow {WORKFLOW}\n"
        "```"
    )


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="Release version, for example 1.1.0")
    parser.add_argument("--changelog", default="CHANGELOG.md", help="Path to CHANGELOG.md")
    parser.add_argument("--output", help="Write release notes to this file")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Only verify that a non-empty section for the version exists",
    )
    args = parser.parse_args(argv)

    version = args.version.strip()
    if not version or version.lower() == "unreleased":
        return fail("A concrete release version is required; '[Unreleased]' is never accepted.")

    changelog_path = pathlib.Path(args.changelog)
    try:
        text = changelog_path.read_text(encoding="utf-8")
    except OSError as exc:
        return fail(f"Could not read {changelog_path}: {exc}")

    section = extract_section(text, version)
    if section is None:
        return fail(f"{changelog_path} has no '## [{version}]' section.")
    if not section.strip():
        return fail(f"The '## [{version}]' section in {changelog_path} is empty.")

    if args.check:
        print(f"OK: {changelog_path} contains a non-empty section for {version}.")
        return 0

    notes = section + "\n\n" + build_footer(version) + "\n"
    if args.output:
        output_path = pathlib.Path(args.output)
        try:
            output_path.write_text(notes, encoding="utf-8", newline="\n")
        except OSError as exc:
            return fail(f"Could not write {output_path}: {exc}")
        print(f"Wrote release notes for {version} to {output_path}.")
        return 0

    sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
