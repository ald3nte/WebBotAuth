#!/usr/bin/env python3
"""Validate the generated CycloneDX SBOM against the packed packages.

Checks (fail closed):
- valid CycloneDX 1.6 JSON with metadata component name `WebBotAuth` and the
  expected version;
- `BouncyCastle.Cryptography` is present and no test packages (xunit,
  Microsoft.NET.Test.Sdk) leaked into the runtime graph;
- the package directory contains exactly the expected 3 `.nupkg` and 3
  `.snupkg` files for the version and no SBOM is packed inside a package;
- every third-party `<dependency>` in each nuspec matches an SBOM component
  id + version, and every SBOM component is declared by at least one package.

Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
import xml.etree.ElementTree as ET
import zipfile

PACKAGE_IDS = ("WebBotAuth", "WebBotAuth.HttpClient", "WebBotAuth.AspNetCore")
EXPECTED_BC = "BouncyCastle.Cryptography"


def fail(errors: list[str]) -> int:
    for error in errors:
        print(f"ERROR: {error}", file=sys.stderr)
    return 1


def local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def normalize_dependency_version(value: str) -> str:
    value = value.strip()
    if value.startswith("[") and value.endswith("]") and "," not in value:
        value = value[1:-1].strip()
    return value


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", required=True, help="Path to the CycloneDX JSON SBOM")
    parser.add_argument("--packages", required=True, help="Directory containing the packed packages")
    parser.add_argument("--version", required=True, help="Expected release version")
    args = parser.parse_args(argv)

    version = args.version.strip()
    if not version:
        return fail(["A non-empty --version is required."])

    errors: list[str] = []

    sbom_path = pathlib.Path(args.sbom)
    try:
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return fail([f"Could not read SBOM {sbom_path}: {exc}"])

    if not isinstance(sbom, dict):
        return fail(["SBOM root must be a JSON object."])

    if sbom.get("bomFormat") != "CycloneDX":
        errors.append(f"bomFormat must be 'CycloneDX', got {sbom.get('bomFormat')!r}.")
    if sbom.get("specVersion") != "1.6":
        errors.append(f"specVersion must be '1.6', got {sbom.get('specVersion')!r}.")

    metadata = sbom.get("metadata")
    component = metadata.get("component") if isinstance(metadata, dict) else None
    if not isinstance(component, dict):
        errors.append("metadata.component is missing.")
    else:
        if component.get("name") != "WebBotAuth":
            errors.append(f"metadata.component.name must be 'WebBotAuth', got {component.get('name')!r}.")
        if component.get("version") != version:
            errors.append(
                f"metadata.component.version must be {version!r}, got {component.get('version')!r}."
            )

    raw_components = sbom.get("components")
    if not isinstance(raw_components, list):
        errors.append("components must be an array.")
        raw_components = []

    sbom_components: dict[str, set[str]] = {}
    for item in raw_components:
        if not isinstance(item, dict):
            errors.append("Every SBOM component must be an object.")
            continue
        name = item.get("name")
        component_version = item.get("version")
        if not isinstance(name, str) or not name or not isinstance(component_version, str) or not component_version:
            errors.append(f"SBOM component is missing name/version: {item!r}.")
            continue
        sbom_components.setdefault(name.lower(), set()).add(component_version)

    # Runtime third-party closure must contain BouncyCastle and no test packages.
    if EXPECTED_BC.lower() not in sbom_components:
        errors.append(f"SBOM is missing the required runtime component {EXPECTED_BC}.")
    for name in sbom_components:
        if name == "xunit" or name.startswith("xunit.") or name == "microsoft.net.test.sdk":
            errors.append(f"SBOM contains test-only package {name!r}.")

    packages_dir = pathlib.Path(args.packages)
    if not packages_dir.is_dir():
        return fail(errors + [f"Packages directory {packages_dir} does not exist."])

    expected_nupkg = {f"{package_id}.{version}.nupkg" for package_id in PACKAGE_IDS}
    expected_snupkg = {f"{package_id}.{version}.snupkg" for package_id in PACKAGE_IDS}
    expected_files = expected_nupkg | expected_snupkg

    actual_files = {
        entry.name
        for entry in packages_dir.iterdir()
        if entry.is_file() and entry.name.lower().endswith((".nupkg", ".snupkg"))
    }
    missing = sorted(expected_files - actual_files)
    extra = sorted(actual_files - expected_files)
    if missing:
        errors.append(f"Missing package files: {', '.join(missing)}.")
    if extra:
        errors.append(f"Unexpected package files: {', '.join(extra)}.")

    declared_by_packages: set[tuple[str, str]] = set()
    for filename in sorted(expected_nupkg & actual_files):
        package_path = packages_dir / filename
        try:
            with zipfile.ZipFile(package_path) as archive:
                names = archive.namelist()
                nuspecs = [name for name in names if name.lower().endswith(".nuspec")]
                if len(nuspecs) != 1:
                    errors.append(f"{filename}: expected exactly one .nuspec, found {len(nuspecs)}.")
                    continue
                if any(name.lower().endswith(".cdx.json") for name in names):
                    errors.append(f"{filename}: SBOM must not be packed inside the package.")
                nuspec_text = archive.read(nuspecs[0]).decode("utf-8")
        except (OSError, KeyError, UnicodeDecodeError, zipfile.BadZipFile) as exc:
            errors.append(f"{filename}: could not read package: {exc}")
            continue

        try:
            root = ET.fromstring(nuspec_text)
        except ET.ParseError as exc:
            errors.append(f"{filename}: invalid nuspec XML: {exc}")
            continue

        for element in root.iter():
            if local_name(element.tag) != "dependency":
                continue
            dep_id = (element.attrib.get("id") or "").strip()
            dep_version = normalize_dependency_version(element.attrib.get("version") or "")
            if not dep_id or not dep_version:
                errors.append(f"{filename}: dependency entry is missing id or version: {element.attrib!r}.")
                continue
            if dep_id.lower().startswith("webbotauth"):
                continue
            declared_by_packages.add((dep_id.lower(), dep_version))
            versions = sbom_components.get(dep_id.lower())
            if not versions or dep_version not in versions:
                errors.append(
                    f"{filename}: nuspec dependency {dep_id} {dep_version} does not match any SBOM component."
                )

    for name, versions in sorted(sbom_components.items()):
        for component_version in sorted(versions):
            if (name, component_version) not in declared_by_packages:
                errors.append(
                    f"SBOM component {name} {component_version} is not declared as a third-party dependency by any package."
                )

    if errors:
        return fail(errors)

    component_summary = ", ".join(
        f"{name} {'/'.join(sorted(versions))}" for name, versions in sorted(sbom_components.items())
    )
    print(
        f"SBOM verified: CycloneDX 1.6, WebBotAuth {version}, components: {component_summary}; "
        f"{len(expected_nupkg)} nupkg + {len(expected_snupkg)} snupkg verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
