#!/usr/bin/env python3
"""Check WebBotAuth public copy, facts, links and legal hashes for consistency.

Python 3 standard library only. No network access, no secrets and no file writes
(the legal hash files are read-only here; scripts/update-legal-hashes.ps1 remains
the only tool that rewrites hash values).

Exit codes: 0 clean (warnings allowed), 1 findings, 2 parse/config error.
"""

from __future__ import annotations

import argparse
import hashlib
import html as html_module
import importlib.util
import json
import re
import sys
import tempfile
import urllib.parse
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

# ---------------------------------------------------------------------------
# Canonical facts. Update these only together with owner-approved price,
# license or seller changes (see docs/RELEASING.md / R12b SOP).
# ---------------------------------------------------------------------------
CANONICAL_ORIGIN = "https://webbotauth.codeblinders.dev"
REPOSITORY_URL = "https://github.com/ald3nte/WebBotAuth"
EXPECTED_TFMS = ("net8.0", "net9.0", "net10.0")
EOL_TFMS = ("net8.0", "net9.0")
EXPECTED_TFM_STRING = ";".join(EXPECTED_TFMS)
SELLER_NAME = "CODE BLINDERS DAWID ALEJSKI"
SELLER_ADDRESS = "ul. Łódzka 103, 62-060 Witobel"
SELLER_NIP = "NIP 7773396742"
ALLOWED_EMAILS = {
    "sales@codeblinders.dev",
    "support@codeblinders.dev",
    "security@codeblinders.dev",
    "privacy@codeblinders.dev",
    "conduct@codeblinders.dev",
}

LEGAL_SITE_PAGES = {
    "terms.html",
    "privacy.html",
    "refunds.html",
    "commercial-license.html",
}
LEGAL_INPUT_FILES = [
    "LICENSE.md",
    "LICENSE-SMALL-BUSINESS.md",
    "LICENSE-COMMERCIAL.md",
    "site/terms.html",
    "site/privacy.html",
    "site/refunds.html",
    "site/commercial-license.html",
    "site/assets/config.js",
]
SRC_LICENSE_ID_FILES = [
    "src/WebBotAuth/WebBotAuthSigning.cs",
    "src/WebBotAuth/WebBotAuthVerification.cs",
    "src/WebBotAuth/WebBotAuthDirectoryKeyResolver.cs",
    "src/WebBotAuth.AspNetCore/WebBotAuthMiddleware.cs",
    "src/WebBotAuth.AspNetCore/WebBotAuthDirectoryEndpoint.cs",
    "src/WebBotAuth.HttpClient/WebBotAuthSigningHandler.cs",
]
REQUIRED_FILES = [
    "README.md",
    "SUPPORT.md",
    "SECURITY.md",
    "LICENSE.md",
    "LICENSE-SMALL-BUSINESS.md",
    "LICENSE-COMMERCIAL.md",
    "CLA.md",
    "docs/FAQ.md",
    "docs/guides/01-quickstart.md",
    "docs/guides/10-security-model-and-compatibility.md",
    "site/index.html",
    "site/pricing.html",
    "site/checkout.html",
    "site/enterprise.html",
    "site/docs.html",
    "site/contact.html",
    "site/faq.html",
    "site/assets/site.js",
    "site/assets/config.js",
    "site/terms.html",
    "site/privacy.html",
    "site/refunds.html",
    "site/commercial-license.html",
    "infra/paddle-worker/src/index.js",
    "infra/paddle-worker/wrangler.toml",
    "tests/WebBotAuth.Tests/LicenseIdOptionTests.cs",
    "Directory.Build.props",
]
TFM_REQUIRED_FILES = [
    "README.md",
    "docs/guides/01-quickstart.md",
    "docs/guides/10-security-model-and-compatibility.md",
    "SECURITY.md",
    "site/index.html",
    "docs/FAQ.md",
    "site/faq.html",
]
LICENSE_MODEL_REQUIRED_FILES = [
    "README.md",
    "docs/FAQ.md",
    "site/pricing.html",
    "site/faq.html",
    "site/commercial-license.html",
    "LICENSE.md",
    "LICENSE-SMALL-BUSINESS.md",
    "LICENSE-COMMERCIAL.md",
]
LICENSE_MODEL_PRICING_FILES = [
    "README.md",
    "site/pricing.html",
]


class ConfigError(Exception):
    pass


@dataclass
class Finding:
    rule: str
    path: str
    line: int
    message: str
    severity: str = "ERROR"

    def format(self) -> str:
        return f"{self.severity} [{self.rule}] {self.path}:{self.line}: {self.message}"


def line_of(text: str, index: int) -> int:
    return text.count("\n", 0, max(0, min(index, len(text)))) + 1


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc


def read_required(root: Path, rel: str) -> str:
    path = root / rel
    if not path.is_file():
        raise ConfigError(f"required file is missing: {rel}")
    return read_text(path)


# ---------------------------------------------------------------------------
# Pure rule helpers (also exercised by --self-test)
# ---------------------------------------------------------------------------
NEGATION_RE = re.compile(
    r"\b(?:not|no|never|does\s+not|do\s+not|isn't|without|none)\b|n't\b", re.I
)
CLAIM_PATTERNS = [
    ("CLAIM-SECURITY-REVIEWED", re.compile(r"security[- ]reviewed", re.I)),
    ("CLAIM-NO-CAPTCHA", re.compile(r"without\s+(?:a\s+|any\s+)?captchas?", re.I)),
    (
        "CLAIM-DETECT-ALL",
        re.compile(
            r"(?:detect|block|stop|catch)\s+(?:all|every)\b.{0,25}\b(?:bots?|automated traffic)",
            re.I,
        ),
    ),
    ("CLAIM-PRODUCTION-READY", re.compile(r"production[- ]ready", re.I)),
    ("CLAIM-BANK-GRADE", re.compile(r"bank[- ]grade", re.I)),
    (
        "CLAIM-CERTAINTY",
        re.compile(r"SOC\s?2|ISO\s?27001|pen[- ]?tested|independently audited", re.I),
    ),
]
# Product claims such as "security-reviewed library" are still claims even when a
# distant "no ... library" (for example "no complete, maintained, security-reviewed
# library") appears earlier in the sentence. Only a direct negation such as
# "not a security-reviewed library" or "never call it a security-reviewed package"
# suppresses this rule.
DIRECT_CLAIM_PATTERNS = [
    (
        "CLAIM-SECURITY-REVIEWED-PRODUCT",
        re.compile(
            r"security[- ]reviewed\s+(?:library|software|package|implementation|project|codebase|product|component|solution)",
            re.I,
        ),
    ),
]
DIRECT_NEGATION_RE = re.compile(
    r"\b(?:not|never|isn't|aren't|is\s+not|are\s+not|no|without)\b[^.,;:!?\n]{0,16}$",
    re.I,
)
CLAUSE_BOUNDARY_RE = re.compile(
    r"[.!?](?=\s)|\n\s*\n|</?(?:p|li|summary|div|h[1-6]|tr|td|th|br|details|section|article)\b[^>]*>",
    re.I,
)


def clause_bounds(text: str, start: int, end: int) -> tuple[int, int]:
    pre = text[:start]
    clause_start = 0
    for match in CLAUSE_BOUNDARY_RE.finditer(pre):
        clause_start = match.end()
    post = text[end:]
    match = CLAUSE_BOUNDARY_RE.search(post)
    clause_end = end + (match.start() if match else len(post))
    return clause_start, clause_end


def scan_claims(text: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for rule, pattern in CLAIM_PATTERNS:
        for match in pattern.finditer(text):
            c_start, c_end = clause_bounds(text, match.start(), match.end())
            clause = text[c_start:c_end]
            rel_start = match.start() - c_start
            rel_end = match.end() - c_start
            # Do not let the matched phrase negate itself (e.g. "without CAPTCHAs").
            clause_wo_match = clause[:rel_start] + " " + clause[rel_end:]
            if NEGATION_RE.search(clause_wo_match):
                continue
            found.append((rule, match.start(), match.group(0)))
    for rule, pattern in DIRECT_CLAIM_PATTERNS:
        for match in pattern.finditer(text):
            prefix = text[max(0, match.start() - 80):match.start()]
            if DIRECT_NEGATION_RE.search(prefix):
                continue
            found.append((rule, match.start(), match.group(0)))
    return found


PRICE_PER_ORG_RE = re.compile(r"\bper\s+organi[sz]ation\b", re.I)
PRICE_FROM_199_RE = re.compile(r"\bfrom\s+\$?\s*199\b", re.I)
PRICE_199_RE = re.compile(r"\$\s*199\b|\bUSD\s*199\b", re.I)
PRICE_899_RE = re.compile(r"\$\s*899\b", re.I)
PRICE_899_PREFIX_RE = re.compile(
    r"(?:from|starts?\s+from|starts?\s+at)\s+\$\s*899\b", re.I
)
PRICE_UNIT_RE = re.compile(r"per\s+legal\s+entity|per\s+Licensed\s+Entity", re.I)
PRICE_CONTEXT_RE = re.compile(r"year|/yr|\bUSD\s*199\b", re.I)
LAUNCH50_LINE_RE = re.compile(
    r"first\s+five|five\s+Standard|\b5\s", re.I
)
LAUNCH_DATE_RE = re.compile(
    r"\b20\d{2}[-/]\d{1,2}[-/]\d{1,2}\b|\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.?\s+\d{1,2},?\s+20\d{2}\b",
    re.I,
)


def line_at(text: str, index: int) -> str:
    start = text.rfind("\n", 0, index) + 1
    end = text.find("\n", index)
    if end == -1:
        end = len(text)
    return text[start:end]


def scan_prices(text: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for match in PRICE_PER_ORG_RE.finditer(text):
        found.append(("PRICE-PER-ORG", match.start(), "use 'per legal entity' instead of 'per organization'"))
    for match in PRICE_FROM_199_RE.finditer(text):
        found.append(("PRICE-FROM-199", match.start(), "Commercial Standard is fixed $199/year, not 'from $199'"))
    has_unit = bool(PRICE_UNIT_RE.search(text))
    for match in PRICE_199_RE.finditer(text):
        line = line_at(text, match.start())
        if not PRICE_CONTEXT_RE.search(line):
            found.append(("PRICE-199-CONTEXT", match.start(), "$199 must be in a year/per-year price context"))
        if not has_unit:
            found.append(("PRICE-199-UNIT", match.start(), "file with $199 must state 'per legal entity' or 'per Licensed Entity'"))
    for match in PRICE_899_RE.finditer(text):
        line = line_at(text, match.start())
        if not PRICE_899_PREFIX_RE.search(line):
            found.append(("PRICE-899-FROM", match.start(), "$899 must be preceded by 'from'/'starts from'/'starts at'"))
    for lineno, line in enumerate(text.splitlines(), start=1):
        if "LAUNCH50" not in line:
            continue
        offset = sum(len(x) + 1 for x in text.splitlines()[: lineno - 1])
        missing = []
        if not re.search(r"50\s*%", line, re.I):
            missing.append("50%")
        if not re.search(r"first\s+year", line, re.I):
            missing.append("first year")
        if not LAUNCH50_LINE_RE.search(line):
            missing.append("first five")
        if not re.search(r"30\s+days", line, re.I):
            missing.append("30 days")
        if missing:
            found.append(("PRICE-LAUNCH50", offset, "LAUNCH50 wording is missing: " + ", ".join(missing)))
        if LAUNCH_DATE_RE.search(line):
            found.append(("PRICE-LAUNCH-DATE", offset, "do not hard-code a LAUNCH50 expiry date in public copy"))
    return found


TFM_TOKEN_RE = re.compile(r"\bnet\d+\.\d+\b", re.I)
TARGETS_DOTNET_RE = re.compile(r"\bTargets?\s+\.NET\s+\d", re.I)


def scan_tfms(text: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for match in TFM_TOKEN_RE.finditer(text):
        token = match.group(0).lower()
        line = line_at(text, match.start())
        if token in EXPECTED_TFMS:
            continue
        if token == "net11.0":
            low = line.lower()
            if "forward" in low or "test target" in low or "not a package target" in low:
                continue
            found.append(("TFM-NET11", match.start(), "net11.0 is allowed only on a line about the forward-compat test target"))
            continue
        found.append(("TFM-UNEXPECTED", match.start(), f"unexpected target framework token: {match.group(0)}"))
    for match in re.finditer(r"\bnetstandard2\.0\b", text, re.I):
        line = line_at(text, match.start())
        if not re.search(r"\bno\b", line, re.I):
            found.append(("TFM-NETSTANDARD", match.start(), "netstandard2.0 may only appear in a 'No ...' statement"))
    return found


def scan_targets_dotnet(text: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for match in TARGETS_DOTNET_RE.finditer(text):
        c_start, c_end = clause_bounds(text, match.start(), match.end())
        sentence = text[c_start:c_end].lower()
        tokens_present = all(t in sentence for t in EXPECTED_TFMS)
        if not tokens_present:
            found.append(("TFM-TARGETS-DOTNET", match.start(), "do not say 'Targets .NET N' without listing all package TFMs in the same sentence"))
    return found


def scan_tfm_requirements(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    low = text.lower()
    for token in EXPECTED_TFMS:
        if token not in low:
            found.append(("TFM-MISSING", f"file must mention {token}"))
    ok_best_effort = False
    for line in text.splitlines():
        if re.search(r"best[\s-]effort", line, re.I) and any(t in line.lower() for t in EOL_TFMS):
            ok_best_effort = True
            break
    if not ok_best_effort:
        found.append(("TFM-BESTEFFORT", "file must state best-effort support for the EOL TFMs (net8.0/net9.0)"))
    return found


CURRENT_VERSION_RE = re.compile(r"Current version:\s*`?(\d+\.\d+\.\d+)")
ADD_VERSION_RE = re.compile(r"--version\s+(\d+\.\d+\.\d+)")
STALE_VERSION_RE = re.compile(r"(?<![\d.])1\.0\.0(?![\d.])")


def scan_versions(text: str, expected: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for regex in (CURRENT_VERSION_RE, ADD_VERSION_RE):
        for match in regex.finditer(text):
            if match.group(1) != expected:
                found.append(("VER-MISMATCH", match.start(), f"version {match.group(1)} does not match VersionPrefix {expected}"))
    if expected != "1.0.0":
        for match in STALE_VERSION_RE.finditer(text):
            line = line_at(text, match.start())
            if "http://" in line or "https://" in line:
                continue
            found.append(("VER-STALE", match.start(), "stale 1.0.0 outside CHANGELOG/URLs"))
    return found


HTML_TAG_RE = re.compile(r"<[^>]+>")


def normalize_copy_text(text: str) -> str:
    """Strip HTML tags and decode entities for content-presence rules."""
    return re.sub(r"\s+", " ", HTML_TAG_RE.sub(" ", html_module.unescape(text)))


def scan_license_model_requirements(text: str) -> list[tuple[str, int, str]]:
    """Require the 1.2.0 Small Business / Commercial model terms in copy and license docs."""
    plain = normalize_copy_text(text)
    found: list[tuple[str, int, str]] = []
    checks = (
        ("Small Business", r"Small\s+Business\b"),
        ("the USD 1,000,000 threshold", r"(?:USD\s*\$?\s*|\$\s*)1,000,000\b"),
        ("Annual Gross Revenue", r"Annual\s+Gross\s+Revenue\b"),
        ("Affiliates", r"\bAffiliates?\b"),
    )
    for label, pattern in checks:
        if not re.search(pattern, plain, re.I):
            found.append(("LICENSE-MODEL", 0, f"must mention {label} in the Small Business / Commercial license model"))
    return found


SMALL_BUSINESS_FREE_RE = re.compile(
    r"Small\s+Business[\s\S]{0,300}?\bFree\b|\bFree\b[\s\S]{0,300}?Small\s+Business",
    re.I,
)
COMMERCIAL_STANDARD_199_RE = re.compile(
    r"(?:\$|USD)\s*199\s*(?:/|\bper\b)?\s*(?:year|yr)\b", re.I
)
PRICE_PER_LEGAL_ENTITY_RE = re.compile(r"per\s+(?:legal\s+entity|Licensed\s+Entity)\b", re.I)
COMMERCIAL_ENTERPRISE_FROM_899_RE = re.compile(r"\bfrom\s*\$\s*899\b", re.I)


def scan_pricing_model(text: str) -> list[tuple[str, int, str]]:
    """Check the public pricing copy states Small Business free, Commercial Standard $199/year per legal entity and Enterprise from $899/year."""
    plain = normalize_copy_text(text)
    found: list[tuple[str, int, str]] = []
    if not SMALL_BUSINESS_FREE_RE.search(plain):
        found.append(("LICENSE-MODEL-PRICE", 0, "must state that the Small Business License is free"))
    if not re.search(r"Commercial\s+Standard\b", plain, re.I):
        found.append(("LICENSE-MODEL-PRICE", 0, "must name Commercial Standard"))
    if not COMMERCIAL_STANDARD_199_RE.search(plain):
        found.append(("LICENSE-MODEL-PRICE", 0, "must state Commercial Standard is $199/year"))
    if not PRICE_PER_LEGAL_ENTITY_RE.search(plain):
        found.append(("LICENSE-MODEL-PRICE", 0, "must state the price is per legal entity"))
    if not re.search(r"Commercial\s+Enterprise\b", plain, re.I):
        found.append(("LICENSE-MODEL-PRICE", 0, "must name Commercial Enterprise"))
    if not COMMERCIAL_ENTERPRISE_FROM_899_RE.search(plain):
        found.append(("LICENSE-MODEL-PRICE", 0, "must state Commercial Enterprise is from $899/year"))
    return found


OLD_LICENSE_CLAIM_PATTERNS = [
    re.compile(
        r"\b(?:any\s+)?(?:business|commercial|organizational|organization|company|legal\s+entity|employer|client)"
        r"(?:\s*(?:,|/|and|or)\s*(?:business|commercial|organizational|organization|company|legal\s+entity))*"
        r"\s*(?:use\s+)?(?:requires?|needs?)\s+(?:a\s+)?(?:paid\s+)?Commercial\s+License\b",
        re.I,
    ),
    re.compile(
        r"\brequires?\s+(?:a\s+)?(?:paid\s+)?Commercial\s+License\s+(?:for\s+)?(?:any\s+)?"
        r"(?:business|commercial|organizational|organization)(?:\s+use)?\b",
        re.I,
    ),
    re.compile(
        r"\bCommercial\s+License\s+is\s+required\s+for\s+(?:any\s+)?"
        r"(?:business|commercial|organizational|organization)\s+use\b",
        re.I,
    ),
]
LICENSE_MODEL_QUALIFIER_RE = re.compile(
    r"1,000,000|\bthreshold\b|\b30[-\s]?day\b|\b30\s+days\b|\bevaluat(?:ion|ing)\b|\babove\b|\bexceed(?:s|ed)?\b|\bcross(?:es|ing)?\b",
    re.I,
)


def scan_old_license_claims(text: str) -> list[tuple[str, int, str]]:
    """Flag blanket 'business/commercial use requires Commercial' claims from the retired model."""
    found: list[tuple[str, int, str]] = []
    for pattern in OLD_LICENSE_CLAIM_PATTERNS:
        for match in pattern.finditer(text):
            c_start, c_end = clause_bounds(text, match.start(), match.end())
            if LICENSE_MODEL_QUALIFIER_RE.search(text[c_start:c_end]):
                continue
            found.append(
                (
                    "LICENSE-MODEL-OLD-CLAIM",
                    match.start(),
                    "blanket business/commercial use requires a Commercial License claim is outdated; qualify with the USD 1,000,000 Annual Gross Revenue threshold/30-day evaluation",
                )
            )
    return found


RETIRED_LICENSE_RE = re.compile(
    r"LICENSE-COMMUNITY(?:\.md)?|Community\s+License|Community/Commercial", re.I
)
HISTORICAL_LICENSE_CONTEXT_RE = re.compile(
    r"\b(?:version\s+scope|not\s+retroactively|retroactively|retired|former(?:ly)?|historical|superseded|"
    r"earlier\s+versions?|older\s+versions?|previous\s+versions?|prior\s+versions?|"
    r"1\.1\.0|applied\s+when\s+they\s+were\s+released|when\s+they\s+were\s+released|released\s+before\s+1\.2\.0)\b",
    re.I,
)


def _license_retired_context(text: str, start: int, end: int) -> str:
    before = text[:start]
    blank = max(before.rfind("\n\n"), before.rfind("\r\n\r\n"))
    context_start = blank + (2 if blank >= 0 and before[blank:blank + 2] == "\n\n" else 4) if blank >= 0 else max(0, start - 300)
    after = text[end:]
    next_blank = re.search(r"\r?\n\s*\r?\n", after)
    context_end = end + next_blank.start() if next_blank else min(len(text), end + 300)
    return text[context_start:context_end]


def scan_retired_license(text: str) -> list[tuple[str, int, str]]:
    """Ban the retired Community License name/file outside explicit historical version-scope notes."""
    found: list[tuple[str, int, str]] = []
    for match in RETIRED_LICENSE_RE.finditer(text):
        context = _license_retired_context(text, match.start(), match.end())
        if HISTORICAL_LICENSE_CONTEXT_RE.search(context):
            continue
        found.append(
            (
                "RETIRED-LICENSE",
                match.start(),
                f"retired Community License reference is not allowed in current public copy/legal docs/package references: {match.group(0)}",
            )
        )
    return found


def scan_readme_links(text: str) -> list[tuple[str, int, str]]:
    """README repository-file Markdown links must be absolute for NuGet rendering."""
    targets: list[tuple[int, str]] = list(extract_markdown_links(text))
    for match in re.finditer(r"(?m)^\s*\[[^\]]+\]:\s*(\S+)", text):
        raw = match.group(1).strip()
        if raw.startswith("<"):
            end = raw.find(">")
            if end != -1:
                raw = raw[1:end]
        else:
            raw = raw.split()[0] if raw.split() else ""
        if raw:
            targets.append((match.start(), raw))
    found: list[tuple[str, int, str]] = []
    for offset, target in targets:
        low = target.lower()
        if low.startswith(("http://", "https://", "mailto:", "tel:", "data:", "#")):
            continue
        found.append(
            (
                "README-ABSOLUTE-LINKS",
                offset,
                f"README Markdown link to a repository file must be an absolute https://github.com/ald3nte/WebBotAuth/... URL for NuGet rendering: {target}",
            )
        )
    return found


LICID_MENTION_RE = re.compile(r"LicenseId|License\s+ID|license\s+ID", re.I)
LICID_BANNED_RE = re.compile(
    r"\boptional\b|\binformational\b|\bnot\s+required\b|\bpurely\s+informational\b",
    re.I,
)
REQUIRED_STEP_RE = re.compile(r"required\s+configuration\s+step", re.I)
RUNTIME_RE = re.compile(
    r"not\s+validated|does\s+not\s+validate|never\s+read,\s*validated\s+or\s+enforced",
    re.I,
)


def scan_license_banned(text: str) -> list[tuple[str, int, str]]:
    """Check every line/paragraph that mentions LicenseId / License ID."""
    found: list[tuple[str, int, str]] = []
    offset = 0
    for line in text.splitlines(keepends=True):
        if LICID_MENTION_RE.search(line) and LICID_BANNED_RE.search(line):
            found.append(("LICID-BANNED", offset, "LicenseId wording must not use optional/informational/not required"))
        offset += len(line)
    # Also catch paragraphs in Markdown where mention and banned word are on different wrapped lines.
    if text.lstrip().startswith("#") or "\n\n" in text:
        pos = 0
        paragraphs = re.split(r"(\n\s*\n)", text)
        for part in paragraphs:
            if not part.strip() or re.fullmatch(r"\n\s*\n", part):
                pos += len(part)
                continue
            if LICID_MENTION_RE.search(part) and LICID_BANNED_RE.search(part):
                if not any(f[1] == pos for f in found):
                    banned = LICID_BANNED_RE.search(part)
                    found.append(("LICID-BANNED", pos + (banned.start() if banned else 0), "LicenseId wording must not use optional/informational/not required"))
            pos += len(part)
    # De-duplicate by line.
    dedup: dict[tuple[str, int], tuple[str, int, str]] = {}
    for rule, idx, msg in found:
        line_no = line_of(text, idx)
        key = (rule, line_no)
        if key not in dedup:
            dedup[key] = (rule, idx, msg)
    return list(dedup.values())


def has_required_step(text: str) -> bool:
    return bool(REQUIRED_STEP_RE.search(text))


def has_runtime_statement(text: str) -> bool:
    return bool(RUNTIME_RE.search(text))


SALE_ALWAYS_RE = re.compile(r"opening soon|coming soon|opening shortly", re.I)
SALE_CONFIGURED_RE = re.compile(
    r"sales are not open|not open until|not yet open|payment configuration", re.I
)


def check_sale_text(text: str, configured: bool) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for match in SALE_ALWAYS_RE.finditer(text):
        found.append(("SALE-STALE", match.start(), "stale pre-sales copy is not allowed"))
    if configured:
        for match in SALE_CONFIGURED_RE.finditer(text):
            found.append(("SALE-NOT-CONFIGURED-COPY", match.start(), "sale is configured live; stale not-open copy is not allowed"))
    return found


HASH_RE = re.compile(r"^[0-9a-f]{64}$", re.I)
VERSION_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TERMS_VERSION_LABEL_RE = re.compile(r"\bVersion\s+(\d{4}-\d{2}-\d{2})")
LAST_UPDATED_RE = re.compile(r"(?i)Last\s+updated:\s*(\d{4}-\d{2}-\d{2})")
LICENSE_VERSION_LINE_RE = re.compile(r"(?im)^\s*(?:License\s+)?version\s*:\s*(\d{4}-\d{2}-\d{2})\s*$")
LICENSE_EFFECTIVE_LINE_RE = re.compile(r"(?im)^\s*Effective\s+date:\s*(\d{4}-\d{2}-\d{2})\s*$")
SUMMARY_VERSION_RE = re.compile(r"\bVersion\s*:?\s*(\d{4}-\d{2}-\d{2})\b")
CHECKOUT_VERSION_RE = re.compile(
    r"(Terms(?:\s+of\s+Service)?|Commercial\s+License)[^0-9\n]{0,80}?(\d{4}-\d{2}-\d{2})",
    re.I,
)


def hash_matches(expected_hash: str, actual_hash: str) -> bool:
    return bool(HASH_RE.match(expected_hash or "")) and expected_hash.lower() == (actual_hash or "").lower()


def scan_terms_labels(text: str, expected: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    versions = list(TERMS_VERSION_LABEL_RE.finditer(text))
    if not versions:
        found.append(("LEGAL-TERMS-LABEL", 0, "site/terms.html has no 'Version YYYY-MM-DD' label"))
    for match in versions:
        if match.group(1) != expected:
            found.append(("LEGAL-TERMS-LABEL", match.start(), "site/terms.html version label does not match config.js termsVersion"))
    updated = list(LAST_UPDATED_RE.finditer(text))
    if not updated:
        found.append(("LEGAL-TERMS-LABEL", 0, "site/terms.html has no 'Last updated' date label"))
    for match in updated:
        if match.group(1) != expected:
            found.append(("LEGAL-TERMS-LABEL", match.start(), "site/terms.html 'Last updated' date does not match config.js termsVersion"))
    return found


def scan_license_labels(
    text: str,
    expected: str,
    source: str,
    require_effective: bool = True,
) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    checks = [(LICENSE_VERSION_LINE_RE, "License version")]
    if require_effective:
        checks.append((LICENSE_EFFECTIVE_LINE_RE, "Effective date"))
    for regex, label in checks:
        matches = list(regex.finditer(text))
        if not matches:
            found.append(("LEGAL-LICENSE-LABEL", 0, f"{source} has no '{label}:' line"))
        for match in matches:
            if match.group(1) != expected:
                found.append(
                    (
                        "LEGAL-LICENSE-LABEL",
                        match.start(),
                        f"{source} '{label}:' does not match config.js licenseVersion",
                    )
                )
    return found


def scan_summary_version(text: str, expected: str) -> list[tuple[str, int, str]]:
    matches = list(SUMMARY_VERSION_RE.finditer(text))
    if not matches:
        return [("LEGAL-SUMMARY-LABEL", 0, "site/commercial-license.html has no 'Version YYYY-MM-DD' label")]
    found: list[tuple[str, int, str]] = []
    for match in matches:
        if match.group(1) != expected:
            found.append(
                (
                    "LEGAL-SUMMARY-LABEL",
                    match.start(),
                    "site/commercial-license.html version label does not match config.js licenseVersion",
                )
            )
    return found


def scan_checkout_versions(text: str, terms_version: str, license_version: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    checkout_found = 0
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in CHECKOUT_VERSION_RE.finditer(line):
            checkout_found += 1
            label = match.group(1)
            value = match.group(2)
            expected = terms_version if label.lower().startswith("terms") else license_version
            if value != expected:
                found.append(("LEGAL-CHECKOUT-VERSION", lineno, "checkout version string does not match the matching config.js document version"))
    if checkout_found == 0:
        found.append(("LEGAL-CHECKOUT-LABEL", 0, "no Terms/Commercial License version strings found on checkout page"))
    return found


def compare_legal_versions(cfg: dict[str, str], wrangler: dict[str, str]) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if cfg["termsVersion"] != wrangler["TERMS_VERSION"]:
        found.append(("LEGAL-VERSION", "termsVersion does not match wrangler.toml TERMS_VERSION"))
    if cfg["licenseVersion"] != wrangler["LICENSE_VERSION"]:
        found.append(("LEGAL-VERSION", "licenseVersion does not match wrangler.toml LICENSE_VERSION"))
    return found


LEGAL_ARCHIVE_DOCS = (
    ("terms", "termsVersion", "termsHash", "site/terms.html"),
    ("commercial-license", "licenseVersion", "licenseHash", "LICENSE-COMMERCIAL.md"),
    ("small-business-license", "licenseVersion", None, "LICENSE-SMALL-BUSINESS.md"),
)


def _safe_archive_rel(rel: object) -> bool:
    if not isinstance(rel, str) or not rel or "\\" in rel or rel.startswith("/"):
        return False
    parts = rel.split("/")
    return all(part not in ("", ".", "..") for part in parts)


def check_archive_current(root: Path, archive: Path, cfg: dict[str, str]) -> list[tuple[str, str, str]]:
    """Read-only LEGAL-ARCHIVE-CURRENT check for terms and LICENSE-COMMERCIAL."""
    findings: list[tuple[str, str, str]] = []
    archive_root = Path(archive).resolve()
    manifest_file = archive_root / "MANIFEST.json"
    manifest_label = manifest_file.as_posix()
    if not manifest_file.is_file():
        return [("LEGAL-ARCHIVE-MANIFEST", manifest_label, "archive MANIFEST.json is missing")]
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return [("LEGAL-ARCHIVE-MANIFEST", manifest_label, f"cannot parse archive MANIFEST.json: {exc}")]
    if not isinstance(manifest, list):
        return [("LEGAL-ARCHIVE-MANIFEST", manifest_label, "archive MANIFEST.json must be a JSON array")]

    for doc, version_key, hash_key, source_rel in LEGAL_ARCHIVE_DOCS:
        version = cfg[version_key]
        matches = [
            entry
            for entry in manifest
            if isinstance(entry, dict) and entry.get("doc") == doc and entry.get("version") == version
        ]
        if not matches:
            findings.append(("LEGAL-ARCHIVE-CURRENT", source_rel, f"no archive entry for {doc} version {version}"))
            continue
        source_path = Path(root) / source_rel
        source_bytes = source_path.read_bytes() if source_path.is_file() else None
        for entry in matches:
            rel = entry.get("path")
            sha = str(entry.get("sha256", "")).lower()
            if not _safe_archive_rel(rel):
                findings.append(("LEGAL-ARCHIVE-MANIFEST", source_rel, f"invalid archive path for {doc} {version}"))
                continue
            target = (archive_root / rel).resolve()
            try:
                target.relative_to(archive_root)
            except ValueError:
                findings.append(("LEGAL-ARCHIVE-MANIFEST", source_rel, f"archive path escapes archive root for {doc} {version}"))
                continue
            if not target.is_file():
                findings.append(("LEGAL-ARCHIVE-CURRENT", source_rel, f"archive file is missing for {doc} {version}: {rel}"))
                continue
            data = target.read_bytes()
            actual_hash = hashlib.sha256(data).hexdigest()
            if hash_key is not None:
                expected_hash = cfg[hash_key].lower()
                if sha != expected_hash:
                    findings.append(
                        (
                            "LEGAL-ARCHIVE-CURRENT",
                            source_rel,
                            f"archive SHA-256 for {doc} {version} does not match config.js {hash_key}",
                        )
                    )
                    continue
                if actual_hash != expected_hash:
                    findings.append(
                        (
                            "LEGAL-ARCHIVE-CURRENT",
                            source_rel,
                            f"archive file bytes do not match config.js {hash_key}: {rel}",
                        )
                    )
                    continue
            elif actual_hash != sha:
                findings.append(
                    (
                        "LEGAL-ARCHIVE-CURRENT",
                        source_rel,
                        f"archive file bytes do not match manifest SHA-256 for {doc} {version}: {rel}",
                    )
                )
                continue
            if source_bytes is None or source_bytes != data:
                findings.append(
                    (
                        "LEGAL-ARCHIVE-CURRENT",
                        source_rel,
                        f"current {source_rel} is missing or differs from archive file {rel}",
                    )
                )
                continue
    return findings


def html_has_id(html_text: str, fragment: str) -> bool:
    return fragment in extract_html_ids(html_text)


def extract_html_ids(html_text: str) -> set[str]:
    return {m.group(1) for m in re.finditer(r"\bid\s*=\s*[\"']([^\"']+)[\"']", html_text)}


EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def scan_emails(text: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for match in EMAIL_RE.finditer(text):
        address = match.group(0)
        if address.lower() not in ALLOWED_EMAILS:
            found.append(("SELLER-EMAIL", match.start(), f"email address is not in the allowlist: {address}"))
    return found


def scan_seller_footer(text: str) -> list[tuple[str, int, str]]:
    found: list[tuple[str, int, str]] = []
    for needle in (SELLER_NAME, SELLER_ADDRESS, SELLER_NIP):
        if needle not in text:
            found.append(("SELLER-FOOTER", 0, f"site footer is missing: {needle}"))
    for bad in ("Łódzka 101", "Lodzka 101"):
        for match in re.finditer(re.escape(bad), text, re.I):
            found.append(("SELLER-ADDRESS", match.start(), "wrong street number in seller address"))
    return found


def slugify_heading(heading: str) -> str:
    text = heading.strip().lower()
    text = re.sub(r"[`*_~]", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[^\w\s-]", "", text, flags=re.UNICODE)
    text = re.sub(r"\s+", "-", text.strip())
    text = re.sub(r"-+", "-", text)
    return text.strip("-")


def markdown_heading_slugs(md_text: str) -> set[str]:
    slugs: set[str] = set()
    counts: dict[str, int] = {}
    for match in re.finditer(r"(?m)^#{1,6}\s+(.*?)\s*#*\s*$", md_text):
        slug = slugify_heading(match.group(1))
        if not slug:
            continue
        base = slug
        if slug in counts:
            counts[slug] += 1
            slug = f"{slug}-{counts[base]}"
        else:
            counts[slug] = 0
        slugs.add(slug)
    # Explicit HTML anchors in Markdown (for example <a id="security-procurement"></a>).
    slugs.update(extract_html_ids(md_text))
    return slugs


def extract_markdown_links(md_text: str) -> list[tuple[int, str]]:
    links: list[tuple[int, str]] = []
    for match in re.finditer(r"!?\[[^\]]*\]\(([^)\n]+)\)", md_text):
        raw = match.group(1).strip()
        target = raw
        if target.startswith("<"):
            end = target.find(">")
            if end != -1:
                target = target[1:end]
        else:
            target = target.split()[0] if target.split() else ""
        if target:
            links.append((match.start(), target))
    return links


# ---------------------------------------------------------------------------
# Live checker
# ---------------------------------------------------------------------------
class Checker:
    def __init__(self, root: Path, archive: Path | None = None) -> None:
        self.root = root
        self.archive = archive
        self.findings: list[Finding] = []
        self.warnings: list[Finding] = []

    def rel(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return path.as_posix()

    def error(self, rule: str, path: Path | str, line: int, message: str) -> None:
        rel = path if isinstance(path, str) else self.rel(path)
        self.findings.append(Finding(rule, rel, max(1, line), message))

    def warn(self, rule: str, path: Path | str, line: int, message: str) -> None:
        rel = path if isinstance(path, str) else self.rel(path)
        self.warnings.append(Finding(rule, rel, max(1, line), message, severity="WARN"))

    # -- discovery ---------------------------------------------------------
    def public_copy_files(self) -> list[Path]:
        files: list[Path] = []
        for rel in ("README.md", "SUPPORT.md", "docs/FAQ.md"):
            files.append(self.root / rel)
        guides = self.root / "docs" / "guides"
        if guides.is_dir():
            files.extend(sorted(guides.glob("*.md")))
        site = self.root / "site"
        if site.is_dir():
            for path in sorted(site.glob("*.html")):
                if path.name not in LEGAL_SITE_PAGES:
                    files.append(path)
        files.append(site / "assets" / "site.js")
        return files

    # -- SRC ---------------------------------------------------------------
    def check_sources(self) -> dict[str, str]:
        props_path = self.root / "Directory.Build.props"
        try:
            props_tree = ET.fromstring(read_text(props_path))
        except ET.ParseError as exc:
            raise ConfigError(f"cannot parse Directory.Build.props: {exc}") from exc

        def prop(name: str) -> str:
            node = props_tree.find(f".//{name}")
            return (node.text or "").strip() if node is not None else ""

        version = prop("VersionPrefix")
        if not re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", version):
            raise ConfigError(f"Directory.Build.props VersionPrefix is missing or invalid: {version!r}")
        for name, filename in (("PackageLicenseFile", "LICENSE.md"), ("PackageReadmeFile", "README.md")):
            value = prop(name)
            if not value:
                self.error("SRC-PACKAGE-METADATA", props_path, 1, f"{name} is not set in Directory.Build.props")
            elif not (self.root / value).is_file():
                self.error("SRC-PACKAGE-METADATA-FILE", props_path, 1, f"{name} points to a missing file: {value}")

        project_url = prop("PackageProjectUrl")
        parsed = urllib.parse.urlsplit(project_url)
        origin = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
        if origin != CANONICAL_ORIGIN:
            self.error("SRC-PROJECTURL", props_path, 1, "PackageProjectUrl origin does not match canonical site origin")
        repo_url = prop("RepositoryUrl").rstrip("/")
        readme_text = read_required(self.root, "README.md")
        if repo_url != REPOSITORY_URL or REPOSITORY_URL not in readme_text:
            self.error("SRC-REPOURL", props_path, 1, "RepositoryUrl does not match the README GitHub URL")

        csprojs = sorted((self.root / "src").rglob("*.csproj"))
        if not csprojs:
            raise ConfigError("no src/**/*.csproj files found")
        for csproj in csprojs:
            csproj_text = read_text(csproj)
            try:
                tree = ET.fromstring(csproj_text)
            except ET.ParseError as exc:
                raise ConfigError(f"cannot parse {self.rel(csproj)}: {exc}") from exc
            node = tree.find(".//TargetFrameworks")
            if node is None:
                node = tree.find(".//TargetFramework")
            value = (node.text or "").strip() if node is not None else ""
            normalized = ";".join(part.strip() for part in value.split(";") if part.strip())
            if normalized != EXPECTED_TFM_STRING:
                self.error("SRC-TFM", csproj, 1, f"src project target frameworks must be {EXPECTED_TFM_STRING} (found {normalized or 'none'})")
            for asset in ("LICENSE.md", "LICENSE-SMALL-BUSINESS.md", "LICENSE-COMMERCIAL.md"):
                if asset not in csproj_text:
                    self.error(
                        "SRC-PACKAGE-ASSETS",
                        csproj,
                        1,
                        f"src project must pack {asset} (license package assets must be LICENSE.md, licenses/LICENSE-SMALL-BUSINESS.md and licenses/LICENSE-COMMERCIAL.md)",
                    )
        return {"version": version}

    # -- VER/TFM/PRICE/CLAIM/SELLER/SALE/LICID on public copy -------------
    def check_public_copy(self, version: str) -> None:
        for path in self.public_copy_files():
            rel = self.rel(path)
            try:
                text = read_text(path)
            except ConfigError as exc:
                raise ConfigError(str(exc)) from exc
            for rule, idx, message in scan_versions(text, version):
                self.error(rule, path, line_of(text, idx), message)
            for rule, idx, message in scan_tfms(text):
                self.error(rule, path, line_of(text, idx), message)
            for rule, idx, message in scan_targets_dotnet(text):
                self.error(rule, path, line_of(text, idx), message)
            for rule, idx, message in scan_prices(text):
                self.error(rule, path, line_of(text, idx), message)
            for rule, idx, message in scan_claims(text):
                self.error(rule, path, line_of(text, idx), message)
            for rule, idx, message in scan_emails(text):
                self.error(rule, path, line_of(text, idx), message)
            for rule, idx, message in scan_license_banned(text):
                self.error(rule, path, line_of(text, idx), message)
            for rule, idx, message in scan_old_license_claims(text):
                self.error(rule, path, line_of(text, idx), message)

        for rel in TFM_REQUIRED_FILES:
            path = self.root / rel
            text = read_required(self.root, rel)
            for rule, message in scan_tfm_requirements(text):
                self.error(rule, path, 1, message)

        # Worker email templates are part of the public copy for claim/price/TFM wording.
        worker_path = self.root / "infra/paddle-worker/src/index.js"
        worker = read_required(self.root, "infra/paddle-worker/src/index.js")
        for rule, idx, message in scan_claims(worker):
            self.error(rule, worker_path, line_of(worker, idx), message)
        for rule, idx, message in scan_prices(worker):
            self.error(rule, worker_path, line_of(worker, idx), message)
        for rule, idx, message in scan_tfms(worker):
            self.error(rule, worker_path, line_of(worker, idx), message)

        # SELLER-* required contact coverage.
        contact_path = self.root / "site/contact.html"
        contact = read_text(contact_path)
        for address in (
            "sales@codeblinders.dev",
            "support@codeblinders.dev",
            "security@codeblinders.dev",
            "privacy@codeblinders.dev",
        ):
            if address not in contact:
                self.error("SELLER-CONTACT", contact_path, 1, f"contact.html is missing {address}")
        conduct_path = self.root / "CODE_OF_CONDUCT.md"
        if "conduct@codeblinders.dev" not in read_required(self.root, "CODE_OF_CONDUCT.md"):
            self.error("SELLER-CONDUCT", conduct_path, 1, "CODE_OF_CONDUCT.md must contain conduct@codeblinders.dev")

        # Site footer + bad address check on every site page (including legal pages, read-only).
        for html_path in sorted((self.root / "site").glob("*.html")):
            html_text = read_text(html_path)
            for rule, idx, message in scan_seller_footer(html_text):
                self.error(rule, html_path, line_of(html_text, idx), message)

    # -- RETIRED / LICENSE MODEL ------------------------------------------
    def retired_scan_files(self) -> list[Path]:
        paths: list[Path] = list(self.public_copy_files())
        for rel in (
            *LEGAL_INPUT_FILES,
            "CLA.md",
            "THIRD-PARTY-NOTICES.md",
            "CONTRIBUTING.md",
            "SECURITY.md",
            "infra/paddle-worker/src/index.js",
            "infra/paddle-worker/README.md",
            "Directory.Build.props",
        ):
            candidate = self.root / rel
            if candidate.is_file() and candidate not in paths:
                paths.append(candidate)
        docs = self.root / "docs"
        if docs.is_dir():
            excluded_prefixes = ("docs/release/", "docs/sales/")
            for path in sorted(docs.rglob("*.md")):
                rel_posix = self.rel(path)
                if path in paths:
                    continue
                if any(rel_posix.startswith(prefix) for prefix in excluded_prefixes):
                    continue
                if rel_posix in ("docs/audit-and-plan.md", "docs/implementation-plan.md"):
                    continue
                paths.append(path)
        src = self.root / "src"
        if src.is_dir():
            paths.extend(sorted(src.rglob("*.csproj")))
        return paths

    def check_retired_and_model(self) -> None:
        old_license_file = self.root / "LICENSE-COMMUNITY.md"
        if old_license_file.exists():
            self.error(
                "RETIRED-LICENSE-FILE",
                old_license_file,
                1,
                "retired LICENSE-COMMUNITY.md must not exist in the current tree or packages",
            )
        for path in self.retired_scan_files():
            text = read_text(path)
            for rule, idx, message in scan_retired_license(text):
                self.error(rule, path, line_of(text, idx), message)

        for rel in LICENSE_MODEL_REQUIRED_FILES:
            path = self.root / rel
            text = read_required(self.root, rel)
            for rule, idx, message in scan_license_model_requirements(text):
                self.error(rule, path, line_of(text, idx) if idx else 1, f"{rel}: {message}")
            if rel in LEGAL_INPUT_FILES or rel in (
                "LICENSE.md",
                "LICENSE-SMALL-BUSINESS.md",
                "LICENSE-COMMERCIAL.md",
                "site/commercial-license.html",
            ):
                for rule, idx, message in scan_old_license_claims(text):
                    self.error(rule, path, line_of(text, idx), message)

        for rel in LICENSE_MODEL_PRICING_FILES:
            path = self.root / rel
            text = read_required(self.root, rel)
            for rule, idx, message in scan_pricing_model(text):
                self.error(rule, path, line_of(text, idx) if idx else 1, f"{rel}: {message}")

    # -- SIGNED ------------------------------------------------------------
    def check_signed(self) -> None:
        readme = read_required(self.root, "README.md")
        readme_path = self.root / "README.md"
        if not re.search(r"(?m)^#{1,6}\s+When not to use WebBotAuth\s*$", readme):
            self.error("SIGNED-README-HEADING", readme_path, 1, "README must contain a 'When not to use WebBotAuth' heading")
        for needle in ("NotSigned", "not detected", "ChatGPT-User"):
            if needle not in readme:
                self.error("SIGNED-README-CLAIM", readme_path, 1, f"README must state '{needle}' in the signed-only explanation")

        faq_path = self.root / "site/faq.html"
        faq = read_required(self.root, "site/faq.html")
        faq_ids = extract_html_ids(faq)
        for anchor in ("when-not-to-use", "license-fit", "security-procurement", "compatibility"):
            if anchor not in faq_ids:
                self.error("SIGNED-FAQ-ANCHOR", faq_path, 1, f"site/faq.html is missing id={anchor!r}")

        index_path = self.root / "site/index.html"
        index = read_required(self.root, "site/index.html")
        hero_match = re.search(r"<section\s+class=[\"'][^\"']*\bhero\b[^\"']*[\"'][^>]*>.*?</section>", index, re.I | re.S)
        if not hero_match:
            self.error("SIGNED-HERO", index_path, 1, "site/index.html has no <section class=\"hero\"> block")
        else:
            hero = hero_match.group(0)
            hero_line = line_of(index, hero_match.start())
            if "signed" not in hero.lower():
                self.error("SIGNED-HERO", index_path, hero_line, "hero must mention signed agents")
            if not re.search(r"NotSigned|does not detect unsigned|only works for agents that sign", hero):
                self.error("SIGNED-HERO", index_path, hero_line, "hero must state that unsigned traffic is NotSigned / not detected")
            if not re.search(r"href=[\"']faq\.html#when-not-to-use[\"']", hero):
                self.error("SIGNED-HERO-LINK", index_path, hero_line, "hero must link to faq.html#when-not-to-use")

        pricing_path = self.root / "site/pricing.html"
        pricing = read_required(self.root, "site/pricing.html")
        if not re.search(r"href=[\"']faq\.html#license-fit[\"']", pricing):
            self.error("SIGNED-PRICING-LINK", pricing_path, 1, "pricing.html must link to faq.html#license-fit")

        for rel in ("site/index.html", "site/pricing.html", "site/docs.html"):
            text = read_required(self.root, rel)
            if not re.search(r"href=[\"']faq\.html(?:#[^\"']*)?[\"']", text):
                self.error("SIGNED-FAQ-LINK", self.root / rel, 1, "page must link to faq.html")

    # -- LICID -------------------------------------------------------------
    def check_license_id(self) -> None:
        readme_path = self.root / "README.md"
        readme = read_required(self.root, "README.md")
        license_section = self.section_after(readme, r"(?m)^##\s+License\s*$")
        if not has_required_step(license_section):
            self.error("LICID-README", readme_path, 1, "README License section must say LicenseId is a required configuration step")
        if not has_runtime_statement(license_section):
            self.error("LICID-README-RUNTIME", readme_path, 1, "README License section must state LicenseId is not validated at runtime")

        quick_path = self.root / "docs/guides/01-quickstart.md"
        quick = read_required(self.root, "docs/guides/01-quickstart.md")
        quick_section = self.section_after(quick, r"(?m)^##\s+.*(?:License\s+ID|LicenseId).*$")
        if not quick_section:
            self.error("LICID-QUICKSTART", quick_path, 1, "quickstart must have a LicenseId section")
        else:
            if not has_required_step(quick_section):
                self.error("LICID-QUICKSTART", quick_path, 1, "quickstart LicenseId section must say required configuration step")
            if not has_runtime_statement(quick_section):
                self.error("LICID-QUICKSTART-RUNTIME", quick_path, 1, "quickstart LicenseId section must state it is not validated at runtime")

        faq_path = self.root / "site/faq.html"
        faq = read_required(self.root, "site/faq.html")
        if not has_required_step(faq):
            self.error("LICID-FAQ", faq_path, 1, "site/faq.html must say LicenseId is a required configuration step")
        if not has_runtime_statement(faq):
            self.error("LICID-FAQ-RUNTIME", faq_path, 1, "site/faq.html must state LicenseId is not validated at runtime")

        pricing_path = self.root / "site/pricing.html"
        pricing = read_required(self.root, "site/pricing.html")
        if not has_required_step(pricing):
            self.error("LICID-PRICING", pricing_path, 1, "pricing.html must say LicenseId is a required configuration step")
        if not has_runtime_statement(pricing):
            self.error("LICID-PRICING-RUNTIME", pricing_path, 1, "pricing.html must state LicenseId is not validated at runtime")

        worker_path = self.root / "infra/paddle-worker/src/index.js"
        worker = read_required(self.root, "infra/paddle-worker/src/index.js")
        for label, start_marker, end_marker in (
            ("HTML", "renderLicenseEmailHtml", "\nexport function renderLicenseEmailText"),
            ("TEXT", "renderLicenseEmailText", "\nasync function paddleFetch"),
        ):
            try:
                start = worker.index(start_marker)
                end = worker.index(end_marker, start)
            except ValueError as exc:
                raise ConfigError(f"cannot locate worker {label} email template") from exc
            body = worker[start:end]
            if not has_required_step(body):
                self.error("LICID-WORKER", worker_path, line_of(worker, start), f"worker {label} email must say required configuration step")
            if not has_runtime_statement(body):
                self.error("LICID-WORKER-RUNTIME", worker_path, line_of(worker, start), f"worker {label} email must state LicenseId is not validated at runtime")
        for rule, idx, message in scan_license_banned(worker):
            self.error(rule, worker_path, line_of(worker, idx), message)
        for rule, idx, message in scan_emails(worker):
            self.error(rule, worker_path, line_of(worker, idx), message)

        for rel in SRC_LICENSE_ID_FILES:
            path = self.root / rel
            text = read_required(self.root, rel)
            lines = text.splitlines()
            prop_idx = next((i for i, line in enumerate(lines) if "public string? LicenseId" in line), None)
            if prop_idx is None:
                self.error("LICID-XML", path, 1, "LicenseId property not found")
                continue
            summary = ""
            for j in range(max(0, prop_idx - 4), prop_idx):
                if "///" in lines[j] and LICID_MENTION_RE.search(lines[j]):
                    summary = lines[j]
                    break
            if not summary:
                self.error("LICID-XML", path, prop_idx + 1, "LicenseId XML summary not found")
            elif not has_required_step(summary):
                self.error("LICID-XML", path, prop_idx, "LicenseId XML summary must say required configuration step")
            for i, line in enumerate(lines):
                if LICID_MENTION_RE.search(line) and LICID_BANNED_RE.search(line):
                    self.error("LICID-BANNED", path, i + 1, "LicenseId XML comment must not use optional/informational/not required")

        test_path = self.root / "tests/WebBotAuth.Tests/LicenseIdOptionTests.cs"
        test_text = read_required(self.root, "tests/WebBotAuth.Tests/LicenseIdOptionTests.cs")
        for match in re.finditer(r"\b(?:public|private|internal)\s+(?:async\s+)?(?:void|Task)\s+(\w+)\s*\(", test_text):
            if "informational" in match.group(1).lower():
                self.error("LICID-TESTNAME", test_path, line_of(test_text, match.start()), "LicenseId test name must not contain 'informational'")

    @staticmethod
    def section_after(text: str, heading_regex: str) -> str:
        match = re.search(heading_regex, text)
        if not match:
            return ""
        rest = text[match.end():]
        next_heading = re.search(r"(?m)^##\s+", rest)
        return rest[: next_heading.start()] if next_heading else rest

    # -- SALE/LEGAL --------------------------------------------------------
    def parse_config(self) -> dict[str, str]:
        config_path = self.root / "site/assets/config.js"
        text = read_required(self.root, "site/assets/config.js")

        def grab(key: str) -> str:
            match = re.search(r"\b" + re.escape(key) + r"\s*:\s*\"([^\"]*)\"", text)
            if not match:
                raise ConfigError(f"missing {key} in site/assets/config.js")
            return match.group(1)

        keys = [
            "environment",
            "clientToken",
            "priceId",
            "termsVersion",
            "licenseVersion",
            "termsHash",
            "licenseHash",
            "salesEmail",
            "supportEmail",
        ]
        return {key: grab(key) for key in keys}

    def parse_wrangler(self) -> dict[str, str]:
        wrangler_path = self.root / "infra/paddle-worker/wrangler.toml"
        text = read_required(self.root, "infra/paddle-worker/wrangler.toml")

        def grab(key: str) -> str:
            match = re.search(r"(?m)^\s*" + re.escape(key) + r"\s*=\s*\"([^\"]*)\"\s*$", text)
            if not match:
                raise ConfigError(f"missing {key} in infra/paddle-worker/wrangler.toml")
            return match.group(1)

        return {
            key: grab(key)
            for key in (
                "STANDARD_PRICE_ID",
                "ADMIN_EMAIL",
                "SUPPORT_EMAIL",
                "TERMS_VERSION",
                "LICENSE_VERSION",
            )
        }

    def check_sale_and_legal(self, cfg: dict[str, str], wrangler: dict[str, str]) -> None:
        def has_value(value: str) -> bool:
            return bool(value.strip()) and "[" not in value

        configured = (
            cfg["environment"] == "production"
            and all(
                has_value(cfg[key])
                for key in ("clientToken", "priceId", "termsVersion", "licenseVersion", "termsHash", "licenseHash")
            )
        )
        scan_files = [
            path
            for path in sorted((self.root / "site").glob("*.html"))
            if path.name not in LEGAL_SITE_PAGES
        ] + [self.root / "site/assets/site.js"]
        for path in scan_files:
            text = read_text(path)
            for rule, idx, message in check_sale_text(text, configured):
                self.error(rule, path, line_of(text, idx), message)

        if cfg["priceId"] != wrangler["STANDARD_PRICE_ID"]:
            self.error("SALE-PRICEID", "site/assets/config.js", 1, "priceId does not match wrangler.toml STANDARD_PRICE_ID")
        if cfg["salesEmail"] != wrangler["ADMIN_EMAIL"]:
            self.error("SALE-EMAIL", "site/assets/config.js", 1, "salesEmail does not match wrangler.toml ADMIN_EMAIL")
        if cfg["supportEmail"] != wrangler["SUPPORT_EMAIL"]:
            self.error("SALE-EMAIL", "site/assets/config.js", 1, "supportEmail does not match wrangler.toml SUPPORT_EMAIL")
        environment = cfg["environment"]
        token = cfg["clientToken"]
        if environment == "production":
            if not token.startswith("live_"):
                self.error("SALE-TOKEN", "site/assets/config.js", 1, "clientToken does not have the expected prefix for production (value not shown)")
        elif environment == "sandbox":
            if not token.startswith("test_"):
                self.error("SALE-TOKEN", "site/assets/config.js", 1, "clientToken does not have the expected prefix for sandbox (value not shown)")
        else:
            self.error("SALE-ENV", "site/assets/config.js", 1, "paddle.environment must be 'production' or 'sandbox'")

        # LEGAL-* (read-only)
        for key in ("termsVersion", "licenseVersion"):
            if not VERSION_DATE_RE.match(cfg[key]):
                self.error("LEGAL-VERSION-FORMAT", "site/assets/config.js", 1, f"{key} must be a YYYY-MM-DD date (found {cfg[key]!r})")
        terms_path = self.root / "site/terms.html"
        license_path = self.root / "LICENSE-COMMERCIAL.md"
        terms_hash = hashlib.sha256(terms_path.read_bytes()).hexdigest()
        license_hash = hashlib.sha256(license_path.read_bytes()).hexdigest()
        if not hash_matches(cfg["termsHash"], terms_hash):
            self.error("LEGAL-TERMS-HASH", terms_path, 1, "SHA-256 of site/terms.html does not match config.js termsHash")
        if not hash_matches(cfg["licenseHash"], license_hash):
            self.error("LEGAL-LICENSE-HASH", license_path, 1, "SHA-256 of LICENSE-COMMERCIAL.md does not match config.js licenseHash")
        for rule, message in compare_legal_versions(cfg, wrangler):
            self.error(rule, "site/assets/config.js", 1, message)

        terms_text = read_text(terms_path)
        for rule, idx, message in scan_terms_labels(terms_text, cfg["termsVersion"]):
            self.error(rule, terms_path, line_of(terms_text, idx), message)

        license_text = read_text(license_path)
        for rule, idx, message in scan_license_labels(license_text, cfg["licenseVersion"], "LICENSE-COMMERCIAL.md"):
            self.error(rule, license_path, line_of(license_text, idx), message)

        for rel in ("LICENSE-SMALL-BUSINESS.md", "LICENSE.md"):
            path = self.root / rel
            text = read_text(path)
            for rule, idx, message in scan_license_labels(text, cfg["licenseVersion"], rel):
                self.error(rule, path, line_of(text, idx), message)

        cla_path = self.root / "CLA.md"
        cla_text = read_text(cla_path)
        for rule, idx, message in scan_license_labels(
            cla_text, cfg["licenseVersion"], "CLA.md", require_effective=False
        ):
            self.error(rule, cla_path, line_of(cla_text, idx), message)

        checkout_path = self.root / "site/checkout.html"
        checkout_text = read_text(checkout_path)
        for rule, lineno, message in scan_checkout_versions(checkout_text, cfg["termsVersion"], cfg["licenseVersion"]):
            self.error(rule, checkout_path, max(1, lineno), message)

        commercial_path = self.root / "site/commercial-license.html"
        commercial_text = read_text(commercial_path)
        for rule, idx, message in scan_summary_version(commercial_text, cfg["licenseVersion"]):
            self.error(rule, commercial_path, line_of(commercial_text, idx) if idx else 1, message)

    # -- LEGAL archive (optional, read-only) --------------------------------
    def check_archive(self, cfg: dict[str, str]) -> None:
        if self.archive is None:
            return
        for rule, path, message in check_archive_current(self.root, self.archive, cfg):
            self.error(rule, path, 1, message)

    # -- LINK --------------------------------------------------------------
    def check_links(self) -> None:
        site_dir = self.root / "site"
        site_html = sorted(site_dir.glob("*.html"))
        ids_cache: dict[Path, set[str]] = {}

        def get_ids(path: Path) -> set[str]:
            if path not in ids_cache:
                ids_cache[path] = extract_html_ids(read_text(path))
            return ids_cache[path]

        for path in site_html:
            text = read_text(path)
            for match in re.finditer(r"\b(?:href|src)\s*=\s*[\"']([^\"']+)[\"']", text, re.I):
                raw = html_module.unescape(match.group(1)).strip()
                if not raw:
                    continue
                low = raw.lower()
                if low.startswith(("mailto:", "tel:", "javascript:", "data:")):
                    continue
                if low.startswith(("http://", "https://", "//")):
                    continue
                path_part, _, fragment = raw.partition("#")
                path_part = path_part.split("?", 1)[0]
                if not path_part:
                    target = path
                elif path_part.startswith("/"):
                    target = site_dir / path_part.lstrip("/")
                else:
                    target = (path.parent / path_part).resolve()
                try:
                    target = target.resolve()
                except OSError:
                    pass
                if not target.is_file():
                    self.error("LINK-HTML-MISSING", path, line_of(text, match.start()), f"local link target does not exist: {raw}")
                    continue
                if fragment and target.suffix.lower() in (".html", ".htm"):
                    target_path = target
                    try:
                        target_path = target_path.relative_to(self.root.resolve())
                    except ValueError:
                        pass
                    if fragment not in get_ids(target):
                        self.error("LINK-ANCHOR", path, line_of(text, match.start()), f"fragment '#{fragment}' has no matching id in {path_part or path.name}")

        md_files: list[Path] = []
        for rel in ("README.md", "SUPPORT.md", "SECURITY.md", "docs/FAQ.md"):
            md_files.append(self.root / rel)
        guides = self.root / "docs" / "guides"
        if guides.is_dir():
            md_files.extend(sorted(guides.glob("*.md")))

        for path in md_files:
            text = read_text(path)
            for offset, target in extract_markdown_links(text):
                low = target.lower()
                if low.startswith(("http://", "https://", "mailto:", "tel:", "data:")):
                    continue
                path_part, _, fragment = target.partition("#")
                path_part = urllib.parse.unquote(path_part)
                if not path_part:
                    target_file = path
                else:
                    target_file = (path.parent / path_part).resolve()
                if not target_file.is_file():
                    self.error("LINK-MD-MISSING", path, line_of(text, offset), f"relative Markdown link target does not exist: {target}")
                    continue
                if fragment:
                    if target_file.suffix.lower() == ".md":
                        if fragment not in markdown_heading_slugs(read_text(target_file)):
                            self.error("LINK-MD-ANCHOR", path, line_of(text, offset), f"Markdown anchor '#{fragment}' has no matching heading in {path_part}")
                    elif target_file.suffix.lower() in (".html", ".htm"):
                        if fragment not in extract_html_ids(read_text(target_file)):
                            self.error("LINK-MD-ANCHOR", path, line_of(text, offset), f"HTML anchor '#{fragment}' has no matching id in {path_part}")

        readme = read_required(self.root, "README.md")
        for rule, idx, message in scan_readme_links(readme):
            self.error(rule, "README.md", line_of(readme, idx), message)
        if "compatibility" not in markdown_heading_slugs(readme):
            self.error("LINK-EXPLICIT", "README.md", 1, "README anchor '#compatibility' does not exist")
        pricing = read_required(self.root, "site/pricing.html")
        if "licensing-faq" not in extract_html_ids(pricing):
            self.error("LINK-EXPLICIT", "site/pricing.html", 1, "pricing.html anchor 'id=\"licensing-faq\"' does not exist")
        faq = read_required(self.root, "site/faq.html")
        faq_ids = extract_html_ids(faq)
        for anchor in ("when-not-to-use", "license-fit", "security-procurement", "compatibility"):
            if anchor not in faq_ids:
                self.error("LINK-EXPLICIT", "site/faq.html", 1, f"faq.html anchor 'id=\"{anchor}\"' does not exist")

    # -- driver ------------------------------------------------------------
    def run(self) -> int:
        for rel in REQUIRED_FILES:
            if not (self.root / rel).is_file():
                raise ConfigError(f"required file is missing: {rel}")
        cfg = self.parse_config()
        wrangler = self.parse_wrangler()
        meta = self.check_sources()
        self.check_public_copy(meta["version"])
        self.check_retired_and_model()
        self.check_signed()
        self.check_license_id()
        self.check_sale_and_legal(cfg, wrangler)
        self.check_archive(cfg)
        self.check_links()

        for item in self.findings:
            print(item.format())
        for item in self.warnings:
            print(item.format())
        if self.findings:
            print(f"Copy consistency check failed: {len(self.findings)} error(s), {len(self.warnings)} warning(s).", file=sys.stderr)
            return 1
        print(f"Copy consistency check passed: 0 errors, {len(self.warnings)} warning(s).")
        return 0


# ---------------------------------------------------------------------------
# Self-tests (in-memory; no repository files needed)
# ---------------------------------------------------------------------------
def run_self_tests() -> int:
    checks: list[tuple[str, bool]] = []

    def expect(name: str, condition: bool) -> None:
        checks.append((name, bool(condition)))

    # CLAIM negation-aware
    expect("claim security-reviewed fails", bool(scan_claims("a security-reviewed library")))
    m6_sentence = (
        ".NET 8/9/10 production stacks had no complete, maintained, security-reviewed "
        "library implementing the full Web Bot Auth flow."
    )
    expect(
        "claim M6 'no ... security-reviewed library' fails",
        any(rule == "CLAIM-SECURITY-REVIEWED-PRODUCT" for rule, _, _ in scan_claims(m6_sentence)),
    )
    expect("claim not security-reviewed passes", not scan_claims("It is not security-reviewed."))
    expect("claim not a security-reviewed library passes", not scan_claims("It is not a security-reviewed library."))
    expect("claim no independent audit passes", not scan_claims("There is no independent audit."))
    expect("claim without CAPTCHAs fails", bool(scan_claims("Works without CAPTCHAs")))
    expect("claim negated without CAPTCHAs passes", not scan_claims("It does not work without CAPTCHAs"))
    expect("claim negated not CAPTCHA passes", not scan_claims("It is not a CAPTCHA; it identifies signed agents."))
    enterprise = (
        "We are a small independent project: the project does not hold SOC 2, ISO 27001 or other "
        "third-party certifications, no third-party penetration test report or independent security "
        "audit is available at this time, no cyber liability insurance is in place, and we do not "
        "provide 24/7 phone support."
    )
    expect("enterprise assurance sentence passes", not scan_claims(enterprise))
    expect("claim not independently audited passes", not scan_claims("It is not independently audited."))
    expect("claim independently audited fails", bool(scan_claims("The library is independently audited.")))
    expect("claim detect all bots fails", bool(scan_claims("Detect all bots with one header.")))
    expect("claim production-ready fails", bool(scan_claims("A production-ready library.")))

    # PRICE
    expect("from $199 fails", any(x[0] == "PRICE-FROM-199" for x in scan_prices("Commercial from $199/year per legal entity")))
    expect("per organization fails", any(x[0] == "PRICE-PER-ORG" for x in scan_prices("$199/year per organization")))
    expect("from $899 passes", not scan_prices("Enterprise from $899/year"))
    expect("199 per legal entity passes", not scan_prices("Commercial Standard $199/year per legal entity."))
    expect("199 without unit fails", any(x[0] == "PRICE-199-UNIT" for x in scan_prices("Commercial Standard $199/year.")))
    expect("899 without from fails", bool(scan_prices("Enterprise $899/year")))
    expect("bad LAUNCH50 fails", bool(scan_prices("Use LAUNCH50 for 50% off")))
    expect(
        "good LAUNCH50 passes",
        not scan_prices("Launch offer: first five Standard customers use code LAUNCH50 for 50% off the first year (valid for 30 days after launch)."),
    )

    # TFM
    expect("net6.0 fails", bool(scan_tfms("Packages target net6.0.")))
    expect("net11.0 forward-compat passes", not scan_tfms("The net11.0 forward-compat test target runs."))
    expect("net11.0 without allowlist fails", bool(scan_tfms("A net11.0 package asset is planned.")))
    expect("Targets .NET 10 fails", bool(scan_targets_dotnet("Targets .NET 10; .NET 8 and 9 assets best-effort.")))
    expect("TFM requirements pass", not scan_tfm_requirements("Targets net8.0, net9.0 and net10.0; net8.0 and net9.0 are best-effort."))
    expect("TFM requirements missing best-effort fails", bool(scan_tfm_requirements("Targets net8.0, net9.0 and net10.0.")))

    # VER
    expect("version match passes", not scan_versions("Current version: `1.1.0`.", "1.1.0"))
    expect("version mismatch fails", bool(scan_versions("Current version: `1.2.0`.", "1.1.0")))
    expect("--version mismatch fails", bool(scan_versions("dotnet add package WebBotAuth --version 1.2.0", "1.1.0")))
    expect("stale 1.0.0 fails", bool(scan_versions("Use 1.0.0 today", "1.1.0")))

    # LICID
    expect("LicenseId optional/informational fails", bool(scan_license_banned("LicenseId is an optional informational setting.")))
    expect("LicenseId not required fails", bool(scan_license_banned("LicenseId is not required.")))
    good_lic = (
        "Commercial license holders must configure LicenseId as a required configuration step for "
        "licensed deployments; WebBotAuth does not validate or enforce LicenseId at runtime."
    )
    expect("LicenseId required-step sentence passes", not scan_license_banned(good_lic))
    expect("required-step phrase detected", has_required_step(good_lic))
    expect("runtime statement detected", has_runtime_statement(good_lic))

    # SALE
    expect("neutral fallback passes configured", not check_sale_text("Online checkout is temporarily unavailable.", True))
    expect("neutral fallback passes not configured", not check_sale_text("Online checkout is temporarily unavailable.", False))
    expect("opening soon fails", bool(check_sale_text("Sales are opening soon", False)))
    expect("configured stale not-open copy fails", bool(check_sale_text("Online sales are not open until the payment configuration is set.", True)))
    expect("not-configured not-open copy is not the configured-state rule", not check_sale_text("Online sales are not open until the payment configuration is set.", False))

    # LEGAL hash
    good_hash = "d178e6304cff19b84cfc44aad727851197880bd817379e8ee66291e95a6a7380"
    expect("hash match passes", hash_matches(good_hash, good_hash.upper()))
    expect("hash mismatch fails", not hash_matches(good_hash, "0" * 64))

    # LEGAL labels / versions (1.2.0)
    expect("terms labels match passes", not scan_terms_labels("Version 2027-01-01 · Last updated: 2027-01-01", "2027-01-01"))
    expect("terms version label mismatch fails", any(r == "LEGAL-TERMS-LABEL" for r, _, _ in scan_terms_labels("Version 2027-01-02 · Last updated: 2027-01-01", "2027-01-01")))
    expect("terms missing version label fails", bool(scan_terms_labels("Last updated: 2027-01-01", "2027-01-01")))
    expect("terms last updated mismatch fails", any(r == "LEGAL-TERMS-LABEL" for r, _, _ in scan_terms_labels("Version 2027-01-01 · Last updated: 2027-01-02", "2027-01-01")))
    expect("terms missing last updated fails", bool(scan_terms_labels("Version 2027-01-01", "2027-01-01")))
    expect("commercial labels match passes", not scan_license_labels("License version: 2027-01-01\nEffective date: 2027-01-01\n", "2027-01-01", "LICENSE-COMMERCIAL.md"))
    expect("commercial version mismatch fails", any(r == "LEGAL-LICENSE-LABEL" for r, _, _ in scan_license_labels("License version: 2027-01-02\nEffective date: 2027-01-01\n", "2027-01-01", "LICENSE-COMMERCIAL.md")))
    expect("commercial effective date mismatch fails", any(r == "LEGAL-LICENSE-LABEL" for r, _, _ in scan_license_labels("License version: 2027-01-01\nEffective date: 2027-01-02\n", "2027-01-01", "LICENSE-COMMERCIAL.md")))
    expect("commercial missing effective date fails", bool(scan_license_labels("License version: 2027-01-01\n", "2027-01-01", "LICENSE-COMMERCIAL.md")))
    expect("small business labels match passes", not scan_license_labels("License version: 2027-01-01\nEffective date: 2027-01-01\n", "2027-01-01", "LICENSE-SMALL-BUSINESS.md"))
    expect("small business version mismatch fails", any(r == "LEGAL-LICENSE-LABEL" for r, _, _ in scan_license_labels("License version: 2027-01-02\nEffective date: 2027-01-01\n", "2027-01-01", "LICENSE-SMALL-BUSINESS.md")))
    expect("small business missing effective date fails", bool(scan_license_labels("License version: 2027-01-01\n", "2027-01-01", "LICENSE-SMALL-BUSINESS.md")))
    expect("license overview labels match passes", not scan_license_labels("License version: 2027-01-01\nEffective date: 2027-01-01\n", "2027-01-01", "LICENSE.md"))
    expect("CLA Version label passes without effective date", not scan_license_labels("# CLA\n\nVersion: 2027-01-01\n", "2027-01-01", "CLA.md", require_effective=False))
    expect("CLA Version mismatch fails", any(r == "LEGAL-LICENSE-LABEL" for r, _, _ in scan_license_labels("Version: 2027-01-02\n", "2027-01-01", "CLA.md", require_effective=False)))
    expect("CLA missing version fails", bool(scan_license_labels("# CLA\n", "2027-01-01", "CLA.md", require_effective=False)))
    expect("summary version match passes", not scan_summary_version("Version: 2027-01-01", "2027-01-01"))
    expect("summary version mismatch fails", any(r == "LEGAL-SUMMARY-LABEL" for r, _, _ in scan_summary_version("Version: 2027-01-02", "2027-01-01")))
    expect("summary missing version fails", any(r == "LEGAL-SUMMARY-LABEL" for r, _, _ in scan_summary_version("<h1>Licensing</h1>", "2027-01-01")))
    expect("checkout versions match passes", not scan_checkout_versions("Terms of Service — version 2027-01-01\nCommercial License — version 2027-01-01", "2027-01-01", "2027-01-01"))
    expect("checkout terms version mismatch fails", any(r == "LEGAL-CHECKOUT-VERSION" for r, _, _ in scan_checkout_versions("Terms of Service — version 2027-01-02", "2027-01-01", "2027-01-01")))
    expect("checkout license version mismatch fails", any(r == "LEGAL-CHECKOUT-VERSION" for r, _, _ in scan_checkout_versions("Commercial License — version 2027-01-02", "2027-01-01", "2027-01-01")))
    expect("checkout with no versions fails", any(r == "LEGAL-CHECKOUT-LABEL" for r, _, _ in scan_checkout_versions("Checkout", "2027-01-01", "2027-01-01")))
    cfg_ok = {"termsVersion": "2027-01-01", "licenseVersion": "2027-01-01"}
    wrangler_ok = {"TERMS_VERSION": "2027-01-01", "LICENSE_VERSION": "2027-01-01"}
    expect("config/wrangler legal versions match", not compare_legal_versions(cfg_ok, wrangler_ok))
    expect("config/wrangler terms version mismatch fails", bool(compare_legal_versions(cfg_ok, {**wrangler_ok, "TERMS_VERSION": "2027-01-02"})))
    expect("config/wrangler license version mismatch fails", bool(compare_legal_versions(cfg_ok, {**wrangler_ok, "LICENSE_VERSION": "2027-01-02"})))

    # RETIRED LICENSE / LICENSE MODEL
    expect("retired file reference fails", bool(scan_retired_license("See LICENSE-COMMUNITY.md for details.")))
    expect("retired community license name fails", bool(scan_retired_license("The Community License is free for individuals.")))
    expect("retired community/commercial wording fails", bool(scan_retired_license("Community/Commercial dual license")))
    expect(
        "historical version-scope note allows Community License",
        not scan_retired_license(
            "Version scope: WebBotAuth 1.1.0 and earlier remain under the license terms that applied when they were released (Community License or Commercial License, as applicable).\n\nWebBotAuth 1.2.0 and later use the Small Business License."
        ),
    )
    expect(
        "historical retired file note allows LICENSE-COMMUNITY.md",
        not scan_retired_license(
            "Version scope: WebBotAuth 1.2.0 and later use the new model. The former `LICENSE-COMMUNITY.md` is retired from 1.2.0 onward and is not included in new packages."
        ),
    )
    expect(
        "retired reference outside historical note still fails",
        bool(scan_retired_license("Version scope: see historical notes.\n\nThe Community License applies to all organizations for 30 days.")),
    )
    model_good = "Small Business License is free below USD 1,000,000 Annual Gross Revenue, including Affiliates."
    expect("license model requirements pass", not scan_license_model_requirements(model_good))
    expect(
        "license model missing revenue term fails",
        any(r == "LICENSE-MODEL" for r, _, _ in scan_license_model_requirements("Small Business is free below USD 1,000,000 with Affiliates.")),
    )
    expect(
        "license model missing threshold fails",
        any(r == "LICENSE-MODEL" for r, _, _ in scan_license_model_requirements("Small Business is free below the threshold with Affiliates and Annual Gross Revenue.")),
    )
    expect(
        "license model missing affiliates fails",
        any(r == "LICENSE-MODEL" for r, _, _ in scan_license_model_requirements("Small Business is free below USD 1,000,000 Annual Gross Revenue.")),
    )
    pricing_good = "Small Business | Free | Commercial Standard: $199/year per legal entity. Commercial Enterprise from $899/year."
    expect("pricing model passes", not scan_pricing_model(pricing_good))
    expect(
        "pricing model missing free fails",
        any(
            r == "LICENSE-MODEL-PRICE"
            for r, _, _ in scan_pricing_model(
                "Small Business | Commercial Standard: $199/year per legal entity. Commercial Enterprise from $899/year."
            )
        ),
    )
    expect(
        "pricing model missing per legal entity fails",
        any(
            r == "LICENSE-MODEL-PRICE"
            for r, _, _ in scan_pricing_model(
                "Small Business | Free | Commercial Standard: $199/year. Commercial Enterprise from $899/year."
            )
        ),
    )
    expect(
        "pricing model missing enterprise from fails",
        any(
            r == "LICENSE-MODEL-PRICE"
            for r, _, _ in scan_pricing_model(
                "Small Business | Free | Commercial Standard: $199/year per legal entity. Commercial Enterprise $899/year."
            )
        ),
    )
    expect(
        "old blanket business-use claim fails",
        any(
            r == "LICENSE-MODEL-OLD-CLAIM"
            for r, _, _ in scan_old_license_claims("Commercial and organizational use requires a Commercial License.")
        ),
    )
    expect(
        "old blanket business-use claim 2 fails",
        any(r == "LICENSE-MODEL-OLD-CLAIM" for r, _, _ in scan_old_license_claims("Business use requires a Commercial License.")),
    )
    expect(
        "qualified threshold claim passes",
        not scan_old_license_claims(
            "A Commercial License is required for organizations at or above USD 1,000,000 Annual Gross Revenue."
        ),
    )
    expect(
        "qualified 30-day claim passes",
        not scan_old_license_claims("After 30 days, continued organizational use requires a Commercial License."),
    )
    expect(
        "old claim with threshold in same sentence passes",
        not scan_old_license_claims(
            "Commercial use requires a Commercial License at or above USD 1,000,000 Annual Gross Revenue."
        ),
    )
    expect("readme relative link fails", bool(scan_readme_links("See [FAQ](docs/FAQ.md).")))
    expect(
        "readme absolute link passes",
        not scan_readme_links("See [FAQ](https://github.com/ald3nte/WebBotAuth/blob/main/docs/FAQ.md)."),
    )
    expect("readme anchor link passes", not scan_readme_links("See [License](#license)."))
    expect("readme external link passes", not scan_readme_links("See [site](https://webbotauth.codeblinders.dev/pricing.html)."))
    expect("readme reference definition relative fails", bool(scan_readme_links("[faq]: docs/FAQ.md\n")))

    # LEGAL archive (optional --archive; temp dirs only)
    archive_mod = None
    try:
        archive_path = Path(__file__).resolve().with_name("legal-archive.py")
        spec = importlib.util.spec_from_file_location("webbotauth_legal_archive_for_checker_tests", archive_path)
        if spec is not None and spec.loader is not None:
            archive_mod = importlib.util.module_from_spec(spec)
            sys.modules[spec.name] = archive_mod
            previous_dont_write_bytecode = sys.dont_write_bytecode
            sys.dont_write_bytecode = True
            try:
                spec.loader.exec_module(archive_mod)
            finally:
                sys.dont_write_bytecode = previous_dont_write_bytecode
    except Exception:
        archive_mod = None
    expect("legal-archive module loads", archive_mod is not None)
    if archive_mod is not None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fixture_root = tmp_path / "repo"
            fixture_archive = tmp_path / "archive"
            (fixture_root / "site" / "assets").mkdir(parents=True)
            terms_bytes = b"<p>Version 2027-01-01 \xc2\xb7 Last updated: 2027-01-01</p>\n"
            license_bytes = b"License version: 2027-01-01\nEffective date: 2027-01-01\n"
            small_business_bytes = b"License version: 2027-01-01\nEffective date: 2027-01-01\n"
            terms_hash = hashlib.sha256(terms_bytes).hexdigest()
            license_hash = hashlib.sha256(license_bytes).hexdigest()
            fixture_cfg = {
                "termsVersion": "2027-01-01",
                "licenseVersion": "2027-01-01",
                "termsHash": terms_hash,
                "licenseHash": license_hash,
            }
            config_text = (
                "window.WEBBOTAUTH_CONFIG = {\n"
                f'  termsVersion: "{fixture_cfg["termsVersion"]}",\n'
                f'  licenseVersion: "{fixture_cfg["licenseVersion"]}",\n'
                f'  termsHash: "{terms_hash}",\n'
                f'  licenseHash: "{license_hash}"\n'
                "};\n"
            )
            (fixture_root / "site/assets/config.js").write_text(config_text, encoding="utf-8")
            (fixture_root / "site/terms.html").write_bytes(terms_bytes)
            (fixture_root / "LICENSE-COMMERCIAL.md").write_bytes(license_bytes)
            (fixture_root / "LICENSE-SMALL-BUSINESS.md").write_bytes(small_business_bytes)
            try:
                archive_mod.snapshot(
                    fixture_root,
                    fixture_archive,
                    docs=["terms", "commercial-license", "small-business-license"],
                    now="2027-01-02T00:00:00Z",
                    source_commit="test",
                )
                snapshot_ok = True
            except Exception:
                snapshot_ok = False
            expect("archive snapshot succeeds", snapshot_ok)
            expect(
                "archive archives small business license",
                snapshot_ok and (fixture_archive / "small-business-license" / "2027-01-01" / "LICENSE-SMALL-BUSINESS.md").is_file(),
            )
            expect("archive current matches config", snapshot_ok and not check_archive_current(fixture_root, fixture_archive, fixture_cfg))

            archived_terms = fixture_archive / "terms" / "2027-01-01" / "terms.html"
            original_archived_terms = archived_terms.read_bytes() if archived_terms.is_file() else b""
            if archived_terms.is_file():
                archived_terms.write_bytes(original_archived_terms + b"tamper")
            expect("archive tampered file fails", snapshot_ok and any(r == "LEGAL-ARCHIVE-CURRENT" for r, _, _ in check_archive_current(fixture_root, fixture_archive, fixture_cfg)))
            if archived_terms.is_file():
                archived_terms.write_bytes(original_archived_terms)

            manifest_file = fixture_archive / "MANIFEST.json"
            manifest = json.loads(manifest_file.read_text(encoding="utf-8")) if manifest_file.is_file() else []
            tampered_manifest = json.loads(json.dumps(manifest))
            if tampered_manifest:
                tampered_manifest[0]["sha256"] = "0" * 64
            manifest_file.write_text(json.dumps(tampered_manifest, indent=2) + "\n", encoding="utf-8")
            expect("archive manifest hash mismatch fails", snapshot_ok and any(r == "LEGAL-ARCHIVE-CURRENT" for r, _, _ in check_archive_current(fixture_root, fixture_archive, fixture_cfg)))
            manifest_file.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            expect("archive current passes after manifest restore", snapshot_ok and not check_archive_current(fixture_root, fixture_archive, fixture_cfg))

            archived_small = fixture_archive / "small-business-license" / "2027-01-01" / "LICENSE-SMALL-BUSINESS.md"
            archived_small_bytes = archived_small.read_bytes() if archived_small.is_file() else b""
            if archived_small.is_file():
                archived_small.write_bytes(archived_small_bytes + b"tamper")
            expect(
                "archive tampered small business file fails",
                snapshot_ok and any(r == "LEGAL-ARCHIVE-CURRENT" for r, _, _ in check_archive_current(fixture_root, fixture_archive, fixture_cfg)),
            )
            if archived_small.is_file():
                archived_small.write_bytes(archived_small_bytes)
            expect("archive small business restore passes", snapshot_ok and not check_archive_current(fixture_root, fixture_archive, fixture_cfg))

            small_business_path = fixture_root / "LICENSE-SMALL-BUSINESS.md"
            small_business_path.write_bytes(small_business_bytes + b"<!-- edited -->")
            expect(
                "archive current small business source mismatch fails",
                snapshot_ok and any(r == "LEGAL-ARCHIVE-CURRENT" for r, _, _ in check_archive_current(fixture_root, fixture_archive, fixture_cfg)),
            )
            small_business_path.write_bytes(small_business_bytes)

            (fixture_root / "site/terms.html").write_bytes(terms_bytes + b"<!-- edited -->")
            expect("archive current docs mismatch fails", snapshot_ok and any(r == "LEGAL-ARCHIVE-CURRENT" for r, _, _ in check_archive_current(fixture_root, fixture_archive, fixture_cfg)))
            refused = False
            try:
                archive_mod.snapshot(fixture_root, fixture_archive, docs=["terms"], now="2027-01-02T00:00:00Z", source_commit="test")
            except archive_mod.ImmutabilityError:
                refused = True
            except Exception:
                refused = False
            expect("archive snapshot refuses same version with different bytes", refused)
            expect("archive bytes unchanged after refused snapshot", archived_terms.is_file() and archived_terms.read_bytes() == original_archived_terms)
            (fixture_root / "site/terms.html").write_bytes(terms_bytes)

            bad_cfg = {**fixture_cfg, "termsHash": "0" * 64}
            expect("archive current config hash mismatch fails", snapshot_ok and any(r == "LEGAL-ARCHIVE-CURRENT" for r, _, _ in check_archive_current(fixture_root, fixture_archive, bad_cfg)))
            expect("archive missing manifest fails", any(r == "LEGAL-ARCHIVE-MANIFEST" for r, _, _ in check_archive_current(fixture_root, tmp_path / "missing-archive", fixture_cfg)))

    # LINK / anchors
    sample_html = '<h2 id="license-fit">License fit</h2><a href="#when-not-to-use">x</a>'
    expect("html id found", html_has_id(sample_html, "license-fit"))
    expect("missing html id fails", not html_has_id(sample_html, "missing-anchor"))
    expect("heading slug", slugify_heading("When not to use Web Bot Auth") == "when-not-to-use-web-bot-auth")
    expect("explicit markdown anchor", "when-not-to-use-web-botauth" in markdown_heading_slugs('<a id="when-not-to-use-web-botauth"></a>\n\n## When not to use WebBotAuth'))

    # SELLER / emails
    expect("bad email fails", bool(scan_emails("contact bad@example.com")))
    expect("allowed email passes", not scan_emails("sales@codeblinders.dev support@codeblinders.dev security@codeblinders.dev privacy@codeblinders.dev conduct@codeblinders.dev"))
    expect("footer missing seller fails", bool(scan_seller_footer("Copyright someone else")))
    expect("wrong address fails", bool(scan_seller_footer(SELLER_NAME + " ul. Łódzka 101 " + SELLER_NIP)))
    expect("correct footer passes", not scan_seller_footer(SELLER_NAME + " " + SELLER_ADDRESS + " " + SELLER_NIP))

    failed = [name for name, ok in checks if not ok]
    if failed:
        for name in failed:
            print(f"SELF-TEST FAIL: {name}", file=sys.stderr)
        print(f"Self-tests failed: {len(failed)}/{len(checks)}.", file=sys.stderr)
        return 1
    print(f"Self-tests passed: {len(checks)}/{len(checks)}.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check WebBotAuth public copy consistency.")
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent.parent), help="repository root to check")
    parser.add_argument("--archive", default=None, help="optional private legal archive directory to check (LEGAL-ARCHIVE-CURRENT)")
    parser.add_argument("--self-test", action="store_true", help="run built-in rule self-tests and exit")
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            return run_self_tests()
        root = Path(args.root).resolve()
        if not root.is_dir():
            raise ConfigError(f"--root is not a directory: {root}")
        archive = Path(args.archive).resolve() if args.archive else None
        return Checker(root, archive=archive).run()
    except ConfigError as exc:
        print(f"ERROR [CONFIG] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # fail closed on unexpected parse/config errors
        print(f"ERROR [CONFIG] unexpected failure: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    raise SystemExit(main())
