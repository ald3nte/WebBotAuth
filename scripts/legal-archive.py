#!/usr/bin/env python3
"""Snapshot and verify the private WebBotAuth legal-document archive.

Python 3 standard library only. No network access, no secrets and no PII.
Reads legal documents and site/assets/config.js from the public repository;
writes only inside the private --archive directory (outside the public repo).

Manifest: MANIFEST.json is a JSON array of entries with the fields
doc, version, path, sha256, archivedAt, sourceCommit, supersededBy. Archived
files are immutable: an existing version folder is never overwritten with
different bytes. Entries are only appended; supersededBy on the previous latest
entry is filled in when a newer version for the same doc is archived.

Exit codes: 0 clean, 1 findings/refused snapshot, 2 config/usage error.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

HASH_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ENTRY_KEYS = ("doc", "version", "path", "sha256", "archivedAt", "sourceCommit", "supersededBy")


class ArchiveError(Exception):
    pass


class ImmutabilityError(ArchiveError):
    pass


@dataclass(frozen=True)
class DocSpec:
    source: str
    filename: str
    fallback_config: str
    version_patterns: tuple[str, ...]


# Order is the canonical snapshot/manifest order (plan layout).
DOCS: dict[str, DocSpec] = {
    "terms": DocSpec(
        "site/terms.html",
        "terms.html",
        "termsVersion",
        (r"\bVersion\s+(\d{4}-\d{2}-\d{2})",),
    ),
    "commercial-license": DocSpec(
        "LICENSE-COMMERCIAL.md",
        "LICENSE-COMMERCIAL.md",
        "licenseVersion",
        (r"(?im)^\s*License\s+version:\s*(\d{4}-\d{2}-\d{2})\s*$",),
    ),
    "privacy": DocSpec(
        "site/privacy.html",
        "privacy.html",
        "termsVersion",
        (r"(?i)Last\s+updated:\s*(\d{4}-\d{2}-\d{2})",),
    ),
    "refunds": DocSpec(
        "site/refunds.html",
        "refunds.html",
        "termsVersion",
        (r"(?i)Last\s+updated:\s*(\d{4}-\d{2}-\d{2})",),
    ),
    "commercial-license-summary": DocSpec(
        "site/commercial-license.html",
        "commercial-license.html",
        "licenseVersion",
        (r"\bVersion\s*:?\s*(\d{4}-\d{2}-\d{2})",),
    ),
    "license-md": DocSpec(
        "LICENSE.md",
        "LICENSE.md",
        "licenseVersion",
        (
            r"(?im)^\s*License\s+version:\s*(\d{4}-\d{2}-\d{2})\s*$",
            r"\bVersion\s+(\d{4}-\d{2}-\d{2})",
        ),
    ),
    "small-business-license": DocSpec(
        "LICENSE-SMALL-BUSINESS.md",
        "LICENSE-SMALL-BUSINESS.md",
        "licenseVersion",
        (
            r"(?im)^\s*License\s+version:\s*(\d{4}-\d{2}-\d{2})\s*$",
            r"\bVersion\s+(\d{4}-\d{2}-\d{2})",
        ),
    ),
    # Retired in the 1.2.0 licensing model (replaced by the Small Business License).
    # Kept only so historical manifest entries and archive files remain valid and
    # hash-checked; never snapshotted, required or drift-checked.
    "community-license": DocSpec(
        "LICENSE-COMMUNITY.md",
        "LICENSE-COMMUNITY.md",
        "licenseVersion",
        (
            r"(?im)^\s*License\s+version:\s*(\d{4}-\d{2}-\d{2})\s*$",
            r"(?im)^\s*(?:License\s+)?version\s*:\s*(\d{4}-\d{2}-\d{2})\b",
            r"\bVersion\s+(\d{4}-\d{2}-\d{2})",
        ),
    ),
    "cla": DocSpec(
        "CLA.md",
        "CLA.md",
        "licenseVersion",
        (
            r"(?im)^\s*License\s+version:\s*(\d{4}-\d{2}-\d{2})\s*$",
            r"(?im)^\s*(?:License\s+)?version\s*:\s*(\d{4}-\d{2}-\d{2})\b",
            r"\bVersion\s+(\d{4}-\d{2}-\d{2})",
        ),
    ),
}

RETIRED_DOCS = frozenset({"community-license"})


def active_docs() -> list[str]:
    return [doc for doc in DOCS if doc not in RETIRED_DOCS]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def manifest_path(archive: Path) -> Path:
    return archive / "MANIFEST.json"


def read_config(root: Path) -> dict[str, str]:
    path = root / "site" / "assets" / "config.js"
    if not path.is_file():
        raise ArchiveError(f"config file is missing: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ArchiveError(f"cannot read {path}: {exc}") from exc

    def grab(key: str) -> str:
        match = re.search(r"\b" + re.escape(key) + r"\s*:\s*\"([^\"]*)\"", text)
        if not match:
            raise ArchiveError(f"missing {key} in site/assets/config.js")
        return match.group(1)

    cfg = {key: grab(key) for key in ("termsVersion", "licenseVersion", "termsHash", "licenseHash")}
    for key in ("termsVersion", "licenseVersion"):
        if not VERSION_RE.match(cfg[key]):
            raise ArchiveError(f"{key} in site/assets/config.js is not a YYYY-MM-DD date: {cfg[key]!r}")
    for key in ("termsHash", "licenseHash"):
        if not HASH_RE.match(cfg[key].lower()):
            raise ArchiveError(f"{key} in site/assets/config.js is not a 64-character hex SHA-256")
    return cfg


def resolve_version(doc: str, text: str, cfg: dict[str, str]) -> str:
    spec = DOCS[doc]
    for pattern in spec.version_patterns:
        values = {match.group(1) for match in re.finditer(pattern, text)}
        if len(values) > 1:
            raise ArchiveError(f"{spec.source} has conflicting version markers: {', '.join(sorted(values))}")
        if values:
            value = values.pop()
            if not VERSION_RE.match(value):
                raise ArchiveError(f"{spec.source} version marker is not YYYY-MM-DD: {value!r}")
            return value
    value = cfg[spec.fallback_config]
    if not VERSION_RE.match(value):
        raise ArchiveError(f"config {spec.fallback_config} is not YYYY-MM-DD: {value!r}")
    return value


def resolve_doc_arg(value: str) -> str:
    raw = value.strip()
    normalized = raw.replace("\\", "/")
    if normalized in DOCS:
        return normalized
    matches = [
        key
        for key, spec in DOCS.items()
        if normalized == spec.source
        or normalized == spec.filename
        or normalized.endswith("/" + spec.source)
    ]
    if len(matches) == 1:
        return matches[0]
    raise ArchiveError(
        f"unknown --doc {value!r}; use one of: {', '.join(DOCS)} (or a tracked legal file path)"
    )


def load_manifest(archive: Path, allow_missing: bool = False) -> list[dict]:
    path = manifest_path(archive)
    if not path.is_file():
        if allow_missing:
            return []
        raise ArchiveError(f"archive manifest is missing: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ArchiveError(f"cannot read {path}: {exc}") from exc
    try:
        data = json.loads(raw)
    except ValueError as exc:
        raise ArchiveError(f"cannot parse {path}: {exc}") from exc
    if not isinstance(data, list):
        raise ArchiveError(f"{path} must contain a JSON array")
    return data


def validate_entry_shape(entry: object) -> str | None:
    if not isinstance(entry, dict):
        return "entry is not a JSON object"
    missing = [key for key in ENTRY_KEYS if key not in entry]
    if missing:
        return "missing keys: " + ", ".join(missing)
    doc = entry["doc"]
    if not isinstance(doc, str) or doc not in DOCS:
        return f"unknown doc key: {doc!r}"
    version = entry["version"]
    if not isinstance(version, str) or not VERSION_RE.match(version):
        return f"invalid version: {version!r}"
    expected_path = f"{doc}/{version}/{DOCS[doc].filename}"
    if entry["path"] != expected_path:
        return f"path must be {expected_path!r} (found {entry['path']!r})"
    sha = entry["sha256"]
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        return "sha256 must be 64 lower-case hexadecimal characters"
    if not isinstance(entry["archivedAt"], str) or not entry["archivedAt"].strip():
        return "archivedAt must be a non-empty string"
    if entry["sourceCommit"] is not None and not isinstance(entry["sourceCommit"], str):
        return "sourceCommit must be a string or null"
    superseded = entry["supersededBy"]
    if superseded is not None and (not isinstance(superseded, str) or not VERSION_RE.match(superseded)):
        return "supersededBy must be a YYYY-MM-DD string or null"
    return None


def atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_manifest(archive: Path, manifest: list[dict]) -> None:
    data = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write(manifest_path(archive), data)


def get_git_head(root: Path) -> str | None:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    value = result.stdout.strip()
    if result.returncode == 0 and re.fullmatch(r"[0-9a-fA-F]{7,64}", value):
        return value.lower()
    return None


def snapshot(
    root: Path,
    archive: Path,
    docs: list[str] | None = None,
    now: str | None = None,
    source_commit: str | None = None,
) -> dict[str, list[dict]]:
    root = Path(root).resolve()
    archive = Path(archive).resolve()
    if not root.is_dir():
        raise ArchiveError(f"repository root is not a directory: {root}")
    cfg = read_config(root)
    manifest = load_manifest(archive, allow_missing=True)
    seen_keys: set[tuple[str, str]] = set()
    for index, entry in enumerate(manifest):
        error = validate_entry_shape(entry)
        if error:
            raise ArchiveError(f"existing MANIFEST.json[{index}] is invalid: {error}")
        key = (entry["doc"], entry["version"])
        if key in seen_keys:
            raise ArchiveError(f"existing MANIFEST.json has duplicate entry for {key[0]} {key[1]}")
        seen_keys.add(key)
    existing_by_key = {(entry["doc"], entry["version"]): entry for entry in manifest}

    if docs:
        selected: list[str] = []
        for raw_doc in docs:
            key = resolve_doc_arg(raw_doc)
            if key in RETIRED_DOCS:
                raise ArchiveError(
                    f"doc {key!r} is retired (source file removed) and cannot be snapshotted"
                )
            if key not in selected:
                selected.append(key)
    else:
        selected = active_docs()
    if not selected:
        raise ArchiveError("no documents selected")

    timestamp = now or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if source_commit is None:
        source_commit = get_git_head(root)

    plans: list[dict] = []
    for doc in selected:
        spec = DOCS[doc]
        source = root / spec.source
        if not source.is_file():
            raise ArchiveError(f"tracked legal file is missing: {spec.source}")
        try:
            data = source.read_bytes()
            text = data.decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise ArchiveError(f"cannot read {spec.source}: {exc}") from exc
        version = resolve_version(doc, text, cfg)
        sha = sha256_bytes(data)
        rel = f"{doc}/{version}/{spec.filename}"
        target = archive / rel
        existing = existing_by_key.get((doc, version))
        if existing is not None:
            if existing["sha256"] != sha or existing["path"] != rel:
                raise ImmutabilityError(
                    f"{doc} {version} is already archived with different bytes/hash "
                    f"({existing['path']}, {existing['sha256']}); refusing to overwrite"
                )
        if target.exists():
            if not target.is_file() or target.read_bytes() != data:
                raise ImmutabilityError(
                    f"archive file {rel} already exists with different bytes; refusing to overwrite"
                )
        plans.append(
            {
                "doc": doc,
                "version": version,
                "path": rel,
                "sha256": sha,
                "data": data,
                "target": target,
            }
        )

    for plan in plans:
        if not plan["target"].exists():
            atomic_write(plan["target"], plan["data"])

    added: list[dict] = []
    unchanged: list[dict] = []
    changed = False
    for plan in plans:
        key = (plan["doc"], plan["version"])
        existing = existing_by_key.get(key)
        if existing is not None:
            unchanged.append(existing)
            continue
        entry = {
            "doc": plan["doc"],
            "version": plan["version"],
            "path": plan["path"],
            "sha256": plan["sha256"],
            "archivedAt": timestamp,
            "sourceCommit": source_commit,
            "supersededBy": None,
        }
        manifest.append(entry)
        existing_by_key[key] = entry
        added.append(entry)
        changed = True

    for doc in sorted({entry["doc"] for entry in manifest}):
        ordered = sorted((entry for entry in manifest if entry["doc"] == doc), key=lambda e: e["version"])
        for index, entry in enumerate(ordered):
            expected = ordered[index + 1]["version"] if index + 1 < len(ordered) else None
            if entry.get("supersededBy") != expected:
                entry["supersededBy"] = expected
                changed = True

    if changed or not manifest_path(archive).is_file():
        write_manifest(archive, manifest)
    return {"added": added, "unchanged": unchanged}


def verify(root: Path, archive: Path) -> list[tuple[str, str, str]]:
    root = Path(root).resolve()
    archive = Path(archive).resolve()
    if not root.is_dir():
        raise ArchiveError(f"repository root is not a directory: {root}")
    cfg = read_config(root)
    findings: list[tuple[str, str, str]] = []
    try:
        manifest = load_manifest(archive)
    except ArchiveError as exc:
        return [("ARCHIVE-MANIFEST", "MANIFEST.json", str(exc))]

    seen: dict[tuple[str, str], dict] = {}
    for index, entry in enumerate(manifest):
        error = validate_entry_shape(entry)
        if error:
            findings.append(("ARCHIVE-MANIFEST", f"MANIFEST.json[{index}]", error))
            continue
        key = (entry["doc"], entry["version"])
        if key in seen:
            findings.append(
                ("ARCHIVE-MANIFEST", entry["path"], f"duplicate manifest entry for {key[0]} {key[1]}")
            )
            continue
        seen[key] = entry
        target = (archive / entry["path"]).resolve()
        try:
            target.relative_to(archive)
        except ValueError:
            findings.append(("ARCHIVE-MANIFEST", entry["path"], "archive path escapes archive root"))
            continue
        if not target.is_file():
            findings.append(("ARCHIVE-FILE-MISSING", entry["path"], "archived file is missing"))
            continue
        try:
            actual = sha256_file(target)
        except OSError as exc:
            findings.append(("ARCHIVE-FILE-MISSING", entry["path"], f"cannot read archived file: {exc}"))
            continue
        if actual != entry["sha256"]:
            findings.append(
                (
                    "ARCHIVE-HASH-MISMATCH",
                    entry["path"],
                    f"archived file SHA-256 {actual} does not match manifest {entry['sha256']}",
                )
            )

    versions_by_doc: dict[str, list[str]] = {}
    for doc, version in seen:
        versions_by_doc.setdefault(doc, []).append(version)
    for doc in sorted(versions_by_doc):
        ordered = sorted(versions_by_doc[doc])
        for index, version in enumerate(ordered):
            expected = ordered[index + 1] if index + 1 < len(ordered) else None
            actual = seen[(doc, version)].get("supersededBy")
            if actual != expected:
                findings.append(
                    (
                        "ARCHIVE-MANIFEST",
                        f"{doc}/{version}",
                        f"supersededBy must be {expected!r} (found {actual!r})",
                    )
                )

    for doc, version_key, hash_key in (
        ("terms", "termsVersion", "termsHash"),
        ("commercial-license", "licenseVersion", "licenseHash"),
    ):
        versions = versions_by_doc.get(doc, [])
        if not versions:
            findings.append(("ARCHIVE-CURRENT", doc, f"no archive snapshot for {doc}"))
            continue
        latest = max(versions)
        config_version = cfg[version_key]
        if latest != config_version:
            findings.append(
                (
                    "ARCHIVE-CURRENT",
                    doc,
                    f"latest archived version {latest} does not match config {version_key} {config_version}",
                )
            )
        entry = seen.get((doc, config_version))
        if entry is None:
            findings.append(
                ("ARCHIVE-CURRENT", doc, f"no archive entry for config {version_key} {config_version}")
            )
        elif entry["sha256"] != cfg[hash_key].lower():
            findings.append(
                (
                    "ARCHIVE-CURRENT",
                    doc,
                    f"archive SHA-256 for {doc} {config_version} does not match config {hash_key}",
                )
            )

    small_business_versions = versions_by_doc.get("small-business-license", [])
    if not small_business_versions:
        findings.append(
            ("ARCHIVE-CURRENT", "small-business-license", "no archive snapshot for small-business-license")
        )
    else:
        latest_small = max(small_business_versions)
        config_license_version = cfg["licenseVersion"]
        if latest_small != config_license_version:
            findings.append(
                (
                    "ARCHIVE-CURRENT",
                    "small-business-license",
                    f"latest archived version {latest_small} does not match config licenseVersion {config_license_version}",
                )
            )
        if ("small-business-license", config_license_version) not in seen:
            findings.append(
                (
                    "ARCHIVE-CURRENT",
                    "small-business-license",
                    f"no archive entry for config licenseVersion {config_license_version}",
                )
            )

    for doc, spec in DOCS.items():
        if doc in RETIRED_DOCS:
            # Retired docs have no current source file and are never required or
            # drift-checked; any historical manifest entries were already validated
            # and hash-checked above.
            continue
        source = root / spec.source
        versions = versions_by_doc.get(doc, [])
        if not versions:
            findings.append(("ARCHIVE-NOT-ARCHIVED", spec.source, f"no archive snapshot for doc {doc!r}"))
        if not source.is_file():
            findings.append(
                ("ARCHIVE-SOURCE-MISSING", spec.source, "tracked legal file is missing from the repository")
            )
            continue
        if not versions:
            continue
        latest = max(versions)
        entry = seen.get((doc, latest))
        current = sha256_file(source)
        if entry is not None and current != entry["sha256"]:
            findings.append(
                (
                    "ARCHIVE-CURRENT-DRIFT",
                    spec.source,
                    f"current file differs from latest archive snapshot {entry['path']}",
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Self-tests (temporary directories only; no network)
# ---------------------------------------------------------------------------
def _config_text(terms_version: str, license_version: str, terms_hash: str, license_hash: str) -> str:
    return (
        "window.WEBBOTAUTH_CONFIG = {\n"
        f'  termsVersion: "{terms_version}",\n'
        f'  licenseVersion: "{license_version}",\n'
        f'  termsHash: "{terms_hash}",\n'
        f'  licenseHash: "{license_hash}"\n'
        "};\n"
    )


def _write_fixture(root: Path, docs: dict[str, bytes], cfg: dict[str, str]) -> None:
    for doc, data in docs.items():
        target = root / DOCS[doc].source
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    config_path = root / "site" / "assets" / "config.js"
    config_path.parent.mkdir(parents=True, exist_ok=True)
    config_path.write_text(
        _config_text(cfg["termsVersion"], cfg["licenseVersion"], cfg["termsHash"], cfg["licenseHash"]),
        encoding="utf-8",
    )


def run_self_tests() -> int:
    checks: list[tuple[str, bool]] = []

    def expect(name: str, condition: bool) -> None:
        checks.append((name, bool(condition)))

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        root = tmp_path / "repo"
        archive = tmp_path / "archive"
        terms_bytes = b"<p>Version 2027-01-01 \xc2\xb7 Last updated: 2027-01-01</p>\n"
        license_bytes = b"License version: 2027-01-01\nEffective date: 2027-01-01\n"
        docs = {
            "terms": terms_bytes,
            "commercial-license": license_bytes,
            "small-business-license": b"License version: 2027-01-01\nEffective date: 2027-01-01\n",
            "privacy": b"<p>Last updated: 2027-01-02</p>\n",
            "refunds": b"<p>Last updated: 2027-01-01</p>\n",
            "commercial-license-summary": b"<h1>Commercial License summary Version: 2027-01-01</h1>\n",
            "license-md": b"WebBotAuth Dual License (Small Business / Commercial)\nLicense version: 2027-01-01\n",
            "cla": b"# Contributor License Agreement\nLicense version: 2027-01-01\n",
        }
        cfg = {
            "termsVersion": "2027-01-01",
            "licenseVersion": "2027-01-01",
            "termsHash": sha256_bytes(terms_bytes),
            "licenseHash": sha256_bytes(license_bytes),
        }
        _write_fixture(root, docs, cfg)

        result = snapshot(root, archive, now="2027-01-02T00:00:00Z", source_commit="test-commit")
        manifest = load_manifest(archive)
        expect("snapshot archives all tracked docs", len(result["added"]) == 8 and len(result["unchanged"]) == 0)
        expect("manifest has all entries", len(manifest) == 8)
        expect("manifest entries use required fields", all(set(entry) == set(ENTRY_KEYS) for entry in manifest))
        expected_paths = {
            "terms/2027-01-01/terms.html",
            "commercial-license/2027-01-01/LICENSE-COMMERCIAL.md",
            "small-business-license/2027-01-01/LICENSE-SMALL-BUSINESS.md",
            "privacy/2027-01-02/privacy.html",
            "refunds/2027-01-01/refunds.html",
            "commercial-license-summary/2027-01-01/commercial-license.html",
            "license-md/2027-01-01/LICENSE.md",
            "cla/2027-01-01/CLA.md",
        }
        expect("manifest layout paths match plan", {entry["path"] for entry in manifest} == expected_paths)
        expect("fresh snapshot verifies clean", verify(root, archive) == [])
        expect("default snapshot excludes retired docs", not any(entry["doc"] == "community-license" for entry in manifest))

        second = snapshot(root, archive, now="2027-01-02T00:01:00Z", source_commit="test-commit")
        expect("repeat snapshot is idempotent", len(second["added"]) == 0 and len(second["unchanged"]) == 8)
        expect("repeat snapshot does not duplicate manifest", len(load_manifest(archive)) == 8)

        archived_terms = archive / "terms" / "2027-01-01" / "terms.html"
        modified_terms = b"<p>Version 2027-01-01 \xc2\xb7 Last updated: 2027-01-01</p>\n<!-- edited -->"
        (root / "site" / "terms.html").write_bytes(modified_terms)
        refused = False
        try:
            snapshot(root, archive, docs=["terms"], now="2027-01-02T00:02:00Z", source_commit="test-commit")
        except ImmutabilityError:
            refused = True
        expect("same version with different bytes is refused", refused)
        expect("refused snapshot leaves archived bytes intact", archived_terms.read_bytes() == terms_bytes)
        expect("current doc drift is reported", any(rule == "ARCHIVE-CURRENT-DRIFT" for rule, _, _ in verify(root, archive)))

        (root / "site" / "terms.html").write_bytes(terms_bytes)
        expect("restored current doc verifies clean", verify(root, archive) == [])

        archived_privacy = archive / "privacy" / "2027-01-02" / "privacy.html"
        archived_privacy.write_bytes(archived_privacy.read_bytes() + b"tamper")
        expect("tampered archive file fails verify", any(rule == "ARCHIVE-HASH-MISMATCH" for rule, _, _ in verify(root, archive)))
        archived_privacy.write_bytes(docs["privacy"])
        expect("restored archive file verifies clean", verify(root, archive) == [])

        tampered = [dict(entry) for entry in load_manifest(archive)]
        tampered[0]["sha256"] = "0" * 64
        manifest_path(archive).write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
        expect("manifest hash mismatch fails verify", any(rule == "ARCHIVE-HASH-MISMATCH" for rule, _, _ in verify(root, archive)))
        write_manifest(archive, manifest)
        expect("restored manifest verifies clean", verify(root, archive) == [])

        config_path = root / "site" / "assets" / "config.js"
        config_path.write_text(_config_text(cfg["termsVersion"], cfg["licenseVersion"], "0" * 64, cfg["licenseHash"]), encoding="utf-8")
        expect("config hash mismatch fails verify", any(rule == "ARCHIVE-CURRENT" for rule, _, _ in verify(root, archive)))
        config_path.write_text(_config_text("2027-01-02", cfg["licenseVersion"], cfg["termsHash"], cfg["licenseHash"]), encoding="utf-8")
        expect("config version mismatch fails verify", any(rule == "ARCHIVE-CURRENT" for rule, _, _ in verify(root, archive)))
        config_path.write_text(_config_text(cfg["termsVersion"], cfg["licenseVersion"], cfg["termsHash"], cfg["licenseHash"]), encoding="utf-8")

        new_terms = b"<p>Version 2027-01-02 \xc2\xb7 Last updated: 2027-01-02</p>\n"
        (root / "site" / "terms.html").write_bytes(new_terms)
        new_terms_hash = sha256_bytes(new_terms)
        config_path.write_text(_config_text("2027-01-02", cfg["licenseVersion"], new_terms_hash, cfg["licenseHash"]), encoding="utf-8")
        added = snapshot(root, archive, docs=["terms"], now="2027-01-02T00:03:00Z", source_commit="test-commit")
        manifest = load_manifest(archive)
        terms_entries = sorted((entry for entry in manifest if entry["doc"] == "terms"), key=lambda e: e["version"])
        expect("new version appends an entry", len(added["added"]) == 1 and len(terms_entries) == 2)
        expect(
            "older entry gets supersededBy",
            terms_entries[0]["version"] == "2027-01-01"
            and terms_entries[0]["supersededBy"] == "2027-01-02"
            and terms_entries[1]["supersededBy"] is None,
        )
        expect("old archived bytes remain immutable", archived_terms.read_bytes() == terms_bytes)
        expect("new version verifies clean", verify(root, archive) == [])

        traversal = [dict(entry) for entry in load_manifest(archive)]
        traversal[0]["path"] = "../escape.html"
        manifest_path(archive).write_text(json.dumps(traversal, indent=2) + "\n", encoding="utf-8")
        expect("manifest path traversal fails verify", any(rule == "ARCHIVE-MANIFEST" for rule, _, _ in verify(root, archive)))
        write_manifest(archive, manifest)

        # Retired community-license entries remain valid and hash-checked without a current source file.
        legacy_rel = "community-license/2026-12-27/LICENSE-COMMUNITY.md"
        legacy_bytes = b"WebBotAuth Community License\nLicense version: 2026-12-27\n"
        legacy_path = archive / legacy_rel
        legacy_path.parent.mkdir(parents=True, exist_ok=True)
        legacy_path.write_bytes(legacy_bytes)
        legacy_entry = {
            "doc": "community-license",
            "version": "2026-12-27",
            "path": legacy_rel,
            "sha256": sha256_bytes(legacy_bytes),
            "archivedAt": "2027-01-02T00:00:00Z",
            "sourceCommit": "test-commit",
            "supersededBy": None,
        }
        write_manifest(archive, load_manifest(archive) + [legacy_entry])
        expect("legacy retired entry verifies clean without source file", verify(root, archive) == [])
        legacy_path.write_bytes(legacy_bytes + b"tamper")
        expect(
            "tampered legacy retired entry fails hash check",
            any(rule == "ARCHIVE-HASH-MISMATCH" for rule, _, _ in verify(root, archive)),
        )
        legacy_path.write_bytes(legacy_bytes)
        expect("restored legacy entry verifies clean", verify(root, archive) == [])

        legacy_rel2 = "community-license/2026-12-28/LICENSE-COMMUNITY.md"
        legacy_bytes2 = b"WebBotAuth Community License\nLicense version: 2026-12-28\n"
        legacy_path2 = archive / legacy_rel2
        legacy_path2.parent.mkdir(parents=True, exist_ok=True)
        legacy_path2.write_bytes(legacy_bytes2)
        legacy_entry2 = {
            **legacy_entry,
            "version": "2026-12-28",
            "path": legacy_rel2,
            "sha256": sha256_bytes(legacy_bytes2),
        }
        write_manifest(archive, load_manifest(archive) + [legacy_entry2])
        expect(
            "retired supersededBy mismatch is reported",
            any(
                rule == "ARCHIVE-MANIFEST" and loc == "community-license/2026-12-27"
                for rule, loc, _ in verify(root, archive)
            ),
        )
        snapshot(root, archive, docs=["terms"], now="2027-01-02T00:04:00Z", source_commit="test-commit")
        legacy_entries = sorted(
            (entry for entry in load_manifest(archive) if entry["doc"] == "community-license"),
            key=lambda e: e["version"],
        )
        expect(
            "supersededBy logic includes retired docs",
            len(legacy_entries) == 2
            and legacy_entries[0]["supersededBy"] == "2026-12-28"
            and legacy_entries[1]["supersededBy"] is None,
        )
        expect("verify clean after retired supersededBy refresh", verify(root, archive) == [])

        refused_retired = False
        try:
            snapshot(root, archive, docs=["community-license"], now="2027-01-02T00:05:00Z", source_commit="test-commit")
        except ArchiveError:
            refused_retired = True
        expect("explicit snapshot of retired doc is refused", refused_retired)
        default_again = snapshot(root, archive, now="2027-01-02T00:06:00Z", source_commit="test-commit")
        expect("default snapshot excludes retired docs", len(default_again["added"]) == 0)

        missing = verify(root, tmp_path / "empty-archive")
        expect("missing manifest fails verify", any(rule == "ARCHIVE-MANIFEST" for rule, _, _ in missing))

    failed = [name for name, ok in checks if not ok]
    if failed:
        for name in failed:
            print(f"SELF-TEST FAIL: {name}", file=sys.stderr)
        print(f"Self-tests failed: {len(failed)}/{len(checks)}.", file=sys.stderr)
        return 1
    print(f"Self-tests passed: {len(checks)}/{len(checks)}.")
    return 0


def default_root() -> str:
    return str(Path(__file__).resolve().parent.parent)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Snapshot and verify the private WebBotAuth legal archive.")
    parser.add_argument("--self-test", action="store_true", help="run built-in self-tests and exit")
    subparsers = parser.add_subparsers(dest="command")

    snapshot_parser = subparsers.add_parser("snapshot", help="archive current bytes of legal documents")
    snapshot_parser.add_argument("--doc", action="append", default=None, help="doc key or tracked path (repeatable; default all)")
    snapshot_parser.add_argument("--archive", required=True, help="private archive directory")
    snapshot_parser.add_argument("--root", default=default_root(), help="repository root")

    verify_parser = subparsers.add_parser("verify", help="verify manifest hashes, current config and tracked docs")
    verify_parser.add_argument("--archive", required=True, help="private archive directory")
    verify_parser.add_argument("--root", default=default_root(), help="repository root")

    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_tests()
    if args.command is None:
        parser.error("a command is required: snapshot or verify")

    try:
        if args.command == "snapshot":
            result = snapshot(args.root, args.archive, docs=args.doc)
            for entry in result["added"]:
                print(f"Archived {entry['doc']} {entry['version']} -> {entry['path']} ({entry['sha256']})")
            for entry in result["unchanged"]:
                print(f"Already archived {entry['doc']} {entry['version']} -> {entry['path']} (unchanged)")
            if not result["added"]:
                print("No new archive entries.")
            return 0
        findings = verify(args.root, args.archive)
        if findings:
            for rule, location, message in findings:
                print(f"ERROR [{rule}] {location}: {message}")
            print(f"Legal archive verify failed: {len(findings)} finding(s).", file=sys.stderr)
            return 1
        manifest = load_manifest(Path(args.archive).resolve())
        entry_word = "entry" if len(manifest) == 1 else "entries"
        print(f"Legal archive verify passed: {len(manifest)} manifest {entry_word}, current terms/license match config.")
        return 0
    except ImmutabilityError as exc:
        print(f"ERROR [ARCHIVE-IMMUTABLE] {exc}", file=sys.stderr)
        return 1
    except ArchiveError as exc:
        print(f"ERROR [ARCHIVE] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # fail closed on unexpected failures
        print(f"ERROR [ARCHIVE] unexpected failure: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    raise SystemExit(main())
