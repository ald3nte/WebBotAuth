# Releasing WebBotAuth packages

This runbook describes how to build, verify, sign and publish the three NuGet packages (`WebBotAuth`, `WebBotAuth.HttpClient`, `WebBotAuth.AspNetCore`).

## Prerequisites

- .NET SDK 10 (builds the `net8.0`, `net9.0` and `net10.0` targets; the .NET 8, 9 and 10 runtimes are required to run the tests).
- PowerShell 7+ (`pwsh`) on Windows, Linux or macOS (Windows PowerShell 5.1 also works with `powershell -NoProfile -ExecutionPolicy Bypass -File`).
- Python 3 (copy/legal checker, legal archive, vulnerability audit, SBOM validation and changelog helpers) and Node.js 22.13+ for the Paddle Worker tests.
- A nuget.org account with 2FA, owner of the packages, and a configured **Trusted Publishing** policy (recommended) or an API key with a maximum 30-day lifetime as fallback.
- Real `RepositoryUrl` and `PackageProjectUrl` set in `Directory.Build.props`, and all placeholders in `README.md`, community files and `site/` replaced. `verify-packages.ps1` fails closed on missing/placeholder URLs unless you pass `-SkipPublicUrlCheck` for a layout-only pre-release check; `publish.ps1` never skips this check.
- Optional: the private legal archive directory (outside this repository) for `scripts/legal-archive.py --archive <path>` checks.

## Trusted Publishing (preferred)

NuGet API keys created after 2026-08-17 are limited to 30 days, and existing long-lived keys expired on 2026-11-01. Use GitHub Actions OIDC instead of storing a long-lived key.

1. On nuget.org: **username → Trusted Publishing → Add policy**.
   - Repository owner: `ald3nte`
   - Repository: `WebBotAuth`
   - Workflow file: `release.yml` (file name only)
   - Environment: `release`
   - Scope: push new packages and package versions; glob: `WebBotAuth*`
2. In GitHub: create an environment named `release` (Settings → Environments). Add required reviewers if you want a manual approval before publishing.
3. Add a repository secret `NUGET_USER` with your **nuget.org username** (profile name, not email).
4. The policy may be temporarily active for 7 days before the first publish (for private repositories); if no publish happens in that window, restart the window on nuget.org. A successful publish makes it permanently active.
5. Dry-run the workflow before a real release: Actions → **Release NuGet packages** → Run workflow on the release branch or `main` → set `publish` to `false` (leave `resume_run_id` empty). The `verify` job runs without any environment: it runs the copy/legal checks, tests, packs and verifies packages without logging in or pushing. Only the `publish` job uses the `release` environment, so a dry-run with `publish=false` never enters it. Real releases are triggered by pushing a `vX.Y.Z` tag (or by dispatching the workflow on that tag ref with `publish` set to `true`). The `publish` job is also used for partial-publish recovery (`resume_run_id`), which may be dispatched on a non-tag ref permitted by the `release` environment protection rules; see **Partial-publish recovery** below.

If Trusted Publishing cannot be configured before the first package exists, fall back to a manual push with a short-lived API key (scope: push new packages and package versions, glob `WebBotAuth*`, expiry ≤ 30 days). Remove the key after publishing, then fix Trusted Publishing for later versions.

## Steps for a new version

1. Decide the version (SemVer: patch/minor/major, optional `-preview.N` suffix) and update `<VersionPrefix>` in `Directory.Build.props`. For 1.2.0 that is `<VersionPrefix>1.2.0</VersionPrefix>` and `<Copyright>Copyright (c) 2026-2027 CODE BLINDERS DAWID ALEJSKI</Copyright>`. Keep `<WebBotAuthPackageValidationBaseline>` at the last published version (`1.1.0`) so package validation proves API compatibility against it; bump the baseline to the new version only in a follow-up after the new version is published on NuGet.
2. Update legal documents and package license assets:
   - Current legal version/effective date: **`2027-01-01`** (`termsVersion` / `licenseVersion` in `site/assets/config.js`, `TERMS_VERSION` / `LICENSE_VERSION` in `infra/paddle-worker/wrangler.toml`, and the version/effective lines in `LICENSE.md`, `LICENSE-SMALL-BUSINESS.md`, `LICENSE-COMMERCIAL.md`, `CLA.md` and `site/terms.html`).
   - 1.2.0 license model: the free **Small Business License** (`LICENSE-SMALL-BUSINESS.md`) and the paid **Commercial License** (`LICENSE-COMMERCIAL.md`). The former `LICENSE-COMMUNITY.md` is retired and must not exist in the tree or in packages; it remains only in historical git tags, NuGet 1.1.0 packages and the private legal archive.
   - Packages pack `LICENSE.md` at the root and `LICENSE-SMALL-BUSINESS.md` plus `LICENSE-COMMERCIAL.md` under `licenses/`, alongside `README.md`, `THIRD-PARTY-NOTICES.md` and `icon.png` (the same assets in all three `src/*/*.csproj` files).
   - After any change to `site/terms.html` or `LICENSE-COMMERCIAL.md`, update the document version/date first, then run `scripts/update-legal-hashes.ps1` (it validates the document version labels against `config.js` before updating `termsHash` / `licenseHash`), and re-run the copy/legal checker. Update `LICENSE-SMALL-BUSINESS.md` labels together so they match `licenseVersion`.
   - Snapshot and verify the private legal archive only after legal texts and hashes are final: `python scripts/legal-archive.py snapshot --archive <path>` then `python scripts/legal-archive.py verify --archive <path>`. Retired `community-license` archive entries stay untouched and hash-checked; current terms, Commercial License and Small Business License are archived and compared with config/source. Never edit archived files.
3. Update `CHANGELOG.md`: move Unreleased items into a new version section headed exactly `## [X.Y.Z] - <date>` (the version must match `<VersionPrefix>`). The release workflow fails before packing when the tag does not match `VersionPrefix` or when `CHANGELOG.md` has no non-empty `## [X.Y.Z]` section. The GitHub Release notes are extracted from that section only, with a footer linking the NuGet packages, the SBOM filename and the `gh attestation verify` command.
4. Update affected documentation in `docs/guides/`, `docs/FAQ.md`, `README.md` and `site/`. README links to repository files must be absolute (`https://github.com/ald3nte/WebBotAuth/...`) for NuGet rendering. The checker enforces the Small Business/Commercial model terms, pricing ($199/year Commercial Standard per legal entity, Enterprise from $899/year), the USD 1,000,000 Annual Gross Revenue threshold and Affiliates, LicenseId wording (required configuration step for Commercial deployments, not runtime validated), and bans wording from the retired 1.1.0 license outside CHANGELOG history and explicit historical version-scope notes.
5. Run local checks (from the repository root unless noted):

   ```bash
   dotnet build WebBotAuth.sln -c Release
   dotnet test tests/WebBotAuth.Tests/WebBotAuth.Tests.csproj -c Release --nologo -v q
   python scripts/check-copy-consistency.py --self-test
   python scripts/check-copy-consistency.py
   python scripts/legal-archive.py --self-test
   pwsh -NoProfile -File scripts/update-legal-hashes.ps1   # only when legal docs changed; then re-run the checker
   pwsh -NoProfile -File scripts/pack.ps1 -Configuration Release -OutputDirectory artifacts
   pwsh -NoProfile -File scripts/verify-packages.ps1 -PackageDirectory artifacts
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\smoke-test-published.ps1 -Version X.Y.Z -Source artifacts
   dotnet run --project samples/WebBotAuth.LocalDemo -c Release
   cd infra/paddle-worker && npm ci && npm test && npm audit --omit=dev --audit-level=high
   ```

   Expected: build with 0 warnings/errors, 301/301/301 tests on `net8.0`, `net9.0` and `net10.0` (903 total), packages containing three target-framework asset sets (`lib/net8.0`, `lib/net9.0`, `lib/net10.0` with matching nuspec dependency groups) and the expected license assets (`LICENSE.md`, `licenses/LICENSE-SMALL-BUSINESS.md`, `licenses/LICENSE-COMMERCIAL.md`; no retired 1.1.0 license file asset), `All packages verified.`, the 48 Worker tests passing, and the LocalDemo exiting with code 0. The local smoke run uses `-Source artifacts`, creates a temporary consumer outside the repository with an isolated `NUGET_PACKAGES` cache, adds all three packages at `X.Y.Z`, builds and runs the sign/verify smoke program, verifies the installed package license assets (LICENSE.md, README.md, THIRD-PARTY-NOTICES.md, `licenses/LICENSE-SMALL-BUSINESS.md`, `licenses/LICENSE-COMMERCIAL.md`, and no retired 1.1.0 license file) and removes the temporary directory. Before you set real `RepositoryUrl` and `PackageProjectUrl` in `Directory.Build.props`, pass `-SkipPublicUrlCheck` to `verify-packages.ps1` for a layout-only check; the full verification (and the publish script) refuses to proceed until real repository/project URLs are configured.

   The CI workflow also runs a separate `.NET 11` forward-compat job that is non-blocking initially (`continue-on-error: true`). It installs SDK 11 only and runs the opt-in `net11.0` test target (`-p:EnableNet11ForwardCompat=true`) against the `net10.0` assets, expecting 302/302 tests on the `net11.0` leg (301 shared tests plus the forward-compat assertion). It is not a package target; after one green cycle on `main`, remove `continue-on-error` and promote it to a required check.

   Local release helper checks (before tagging):

   ```bash
   python scripts/changelog-notes.py X.Y.Z --check
   python scripts/check-vulnerabilities.py
   dotnet tool restore
   dotnet CycloneDX src/WebBotAuth/WebBotAuth.csproj -o artifacts/sbom -fn "webbotauth-X.Y.Z.cdx.json" -F Json -spv 1.6 -sn WebBotAuth -sv "X.Y.Z" -ns -dpr -ed
   python scripts/verify-sbom.py --sbom artifacts/sbom/webbotauth-X.Y.Z.cdx.json --packages artifacts --version X.Y.Z
   ```

6. Commit on the release branch, push it and open a PR for CI (`ci.yml`: checker self-tests and plain checker, tests, vulnerability audit, pack, package verification, LocalDemo, Node 22 Worker tests). Keep CI green. The final merge into `main` must keep the tagged commit as an ancestor of `main` (fast-forward if `main` is unchanged, otherwise `--no-ff`).
7. **Release order for 1.2.0** (and future license-model releases):

   1. **Branch/PR CI green** (see step 6).
   2. **Optional pre-tag draft GitHub Release:** dispatch **Release NuGet packages** on the release branch with `publish=false`, download the `packages` and `sbom` artifacts, generate `SHA256SUMS.txt` with flat asset names, and create the draft with `gh release create vX.Y.Z --draft --target <release-sha> --title "WebBotAuth X.Y.Z" --notes-file <notes> <assets>`. The tag run below creates the draft if absent and updates it if present.
   3. **Tag:** `git tag vX.Y.Z <release-sha>` and `git push origin vX.Y.Z`. The workflow runs `verify` (checker + self-tests, tag vs `VersionPrefix`, `changelog-notes.py --check`, tests, vulnerability audit, pack, package verification, SBOM generation and verification, attestations and attestation self-verification), then `publish` (protected `release` environment, NuGet Trusted Publishing/OIDC; checks NuGet flatcontainer for each `.nupkg`, skips only an already-published package whose contents match excluding the `.signature.p7s` repository signature, pushes each new `.nupkg` with `--no-symbols`, and then pushes each `.snupkg` separately, **without `--skip-duplicate`**), then `release` (creates or updates a **draft** GitHub Release only; it never publishes the release automatically). If `publish` partially fails, do not move or delete the tag; use **Partial-publish recovery** below.
   4. **Verify NuGet:** `powershell -NoProfile -ExecutionPolicy Bypass -File scripts\smoke-test-published.ps1 -Version X.Y.Z` (polls NuGet.org flatcontainer for all three packages, isolated cache, net10 consumer, license-asset assertions). Inspect all three nuget.org pages: version X.Y.Z listed, README renders with working absolute links, license shows the new `LICENSE.md`, dependencies and symbols are present, package hashes match the workflow artifacts, and `gh attestation verify` passes. NuGet author package signing is not configured; record that and rely on repository/attestation verification.
   5. **Merge to `main`:** merge the release branch into `main` (the tagged commit remains an ancestor) and `git push origin main`. Do not move or delete the tag.
   6. **Deploy the landing page:** Actions → **Deploy landing page to GitHub Pages** → Run workflow on `main` (manual `workflow_dispatch`; the checker runs first). Verify live: pricing columns (Small Business / Commercial Standard / Commercial Enterprise), `commercial-license.html` and terms versions `2027-01-01`, checkout visible versions, `config.js` hashes equal the served files, and no wording from the retired 1.1.0 license in live HTML/meta/OG.
   7. **Deploy the Worker:** `cd infra/paddle-worker && npm ci && npx wrangler deploy` (owner Cloudflare auth). Confirm `LICENSE_VERSION` and `TERMS_VERSION` are `2027-01-01`; `/health` returns OK. No D1 migration is needed for a license/version-only release; existing rows keep the versions recorded at purchase.
   8. **Live checkout test (owner/browser):** open `https://webbotauth.codeblinders.dev/checkout.html`, verify the visible Terms of Service and Commercial License versions are `2027-01-01`, tick all confirmation boxes, open the Paddle overlay ($199/year unchanged) and complete a real purchase (refund afterwards) or inspect the created Paddle transaction. Confirm `customData` includes `terms_version=license_version=2027-01-01`, `terms_hash`/`license_hash` matching the served `config.js` and file hashes, `checkout_reference`, `accepted_at`, `purchaser_confirmed`, `immediate_performance_consent` and `source`; confirm the webhook → Worker → D1 row and certificate email show `2027-01-01` and the new Commercial/Small Business wording. If there is no Paddle login, payment method or browser access, record the blocker and do not publish the GitHub Release.
   9. **Publish the draft GitHub Release:** confirm the draft has the three `.nupkg`, three `.snupkg`, `webbotauth-X.Y.Z.cdx.json` and `SHA256SUMS.txt` (`sha256sum -c SHA256SUMS.txt` in a directory with the downloaded assets), then `gh release edit vX.Y.Z --draft=false --latest`. If release immutability is enabled, all assets and notes must be final before this step (no edits afterwards).
   10. **Deprecate the old NuGet version (`1.1.0`):** on nuget.org deprecate `WebBotAuth`, `WebBotAuth.HttpClient` and `WebBotAuth.AspNetCore` 1.1.0 with reason **Other** and a message pointing to 1.2.0, the Small Business / Commercial license change and the pricing URL. **Do not delete or unlist** 1.1.0; do not alter its packages or the `v1.1.0` tag. Owner login/2FA is required (UI or NuGet API); record the evidence.
   11. **Cleanup and evidence:** remove temporary local artifacts/checksum/test directories, confirm no short-lived API keys remain, and record release evidence (run IDs, artifact hashes, attestation results, smoke output, NuGet page observations, live-checkout transaction reference without card data, Pages deployment, release URL, deprecation records, archive verify output) in the private Lab archive/notes. Never commit secrets, `artifacts/`, `bin/`, `obj/` or internal documents.
8. If this is the first release: send the prefix reservation request (below).
9. Announce significant releases; patch releases usually need no announcement.

## Release integrity & verification

**Dry-run.** Actions → **Release NuGet packages** → Run workflow with `publish` set to `false`. Only `verify` runs: copy/legal consistency checker and self-tests, tag/changelog checks (tag runs only), tests, NuGet vulnerability audit, pack, package verification, SBOM generation and validation, build provenance attestation creation, attestation self-verification and artifact upload. `publish` and `release` are skipped, so the `release` environment is not entered, no package is pushed to nuget.org and no GitHub Release is created. A dry-run still creates attestations for the dry-run package digests in the repository's GitHub attestation store. Download the `packages` and `sbom` artifacts from the run and verify the packages locally:

```bash
for f in artifacts/*.nupkg artifacts/*.snupkg; do
  gh attestation verify "$f" --repo ald3nte/WebBotAuth \
    --signer-workflow ald3nte/WebBotAuth/.github/workflows/release.yml
done
```

The downloaded artifacts are also suitable for creating a pre-tag draft GitHub Release (see step 7.2 above).

**Draft GitHub Release.** A `v*` tag push (or a dispatch on a `v*` tag with `publish=true`) runs `release` only after `publish` succeeds. The workflow creates the release with `--draft` (or updates the existing release, including a pre-created draft, without changing its draft/published state), so it never publishes automatically. Notes come from the exact `CHANGELOG.md` section for `<VersionPrefix>` plus a footer; the release attaches the three `.nupkg`, three `.snupkg`, `webbotauth-X.Y.Z.cdx.json` and `SHA256SUMS.txt`. GitHub Release assets are uploaded flat by basename (the SBOM is `webbotauth-X.Y.Z.cdx.json`, not `sbom/webbotauth-X.Y.Z.cdx.json`; locally the generated file is `artifacts/sbom/webbotauth-X.Y.Z.cdx.json`), and `SHA256SUMS.txt` lists only those flat asset names, so `sha256sum -c SHA256SUMS.txt` passes in a directory containing the downloaded release assets. Tags containing `-` are marked as prereleases (still draft). The owner publishes the draft with `gh release edit vX.Y.Z --draft=false --latest` only after the NuGet, site and live-checkout gates pass. Unrelated runs do not modify existing releases; `v1.0.0` is not rewritten.

**Rerun semantics.** Rerunning a failed run is safe for `verify` (it rebuilds and re-attests the same package digests) and for `release` (it edits the existing draft/release notes and re-uploads assets with `--clobber`; because `release` depends on `publish`, a blocked or rejected `release` environment leaves no GitHub Release created by that run). `publish` intentionally does **not** use `--skip-duplicate`: NuGet rejects a push of an already-published version with a conflict, which fails the job visibly. Pushing the same `.nupkg` with `--no-symbols` first and each `.snupkg` separately avoids duplicate symbol-package conflicts and implicit symbols pushes. For a partial/failed tag-run push, do not re-run the tag workflow blindly and do not re-push existing packages; use **Partial-publish recovery** below (or finish remaining packages with a short-lived API key, or fix forward with a patch version such as `X.Y.(Z+1)`).

**Partial-publish recovery (`resume_run_id`).** If a tag run validated and attempted to publish packages, then partially failed (for example after one `.nupkg` was pushed), complete the release using the exact packages artifact from that failed tag run without moving or deleting the tag:

1. Wait until each already-pushed package version is indexed and visible on NuGet flatcontainer: `https://api.nuget.org/v3-flatcontainer/<id.lower>/<version>/<id.lower>.<version>.nupkg` returns HTTP 200. The recovery publish job performs this content preflight anyway, ignoring NuGet's `.signature.p7s` repository signature when comparing against the workflow-built artifact.
2. Dispatch the workflow on a ref whose `Directory.Build.props` `VersionPrefix` and `CHANGELOG.md` match the release version (for example `main`, provided the `release` environment protection rules allow it; if the environment only allows tag refs, use a permitted tag ref or adjust the policy):
   ```bash
   gh workflow run release.yml --ref main -f publish=true -f resume_run_id=<tag-run-id>
   ```
   For 1.2.0 the failed tag run was `53132397330`, so `-f resume_run_id=53132397330`.
3. The current run's `verify` job still runs normally. The `publish` job uses `actions: read` plus `GH_TOKEN` to run `gh run download <resume_run_id> --repo <repo> -n packages -D artifacts`, so it publishes the exact workflow-built bytes from the earlier tag run rather than rebuilding them. Package verification and build-provenance attestation verification still run against those downloaded packages (the tag-run attestations verify with the repository token).
4. Before pushing each `.nupkg`, the publish job derives the package id and version from the filename (handling dotted ids such as `WebBotAuth.AspNetCore.1.2.0.nupkg`), checks the NuGet flatcontainer URL, and:
   - HTTP 404: pushes the package normally (no `--skip-duplicate`).
   - HTTP 200: downloads the existing package to a temporary file and compares the package **contents** (sorted zip entry names plus the SHA-256 of every entry stream), excluding the NuGet repository signature entry `.signature.p7s`; logs and skips the push only when the contents are identical, and fails with an error when any entry name or bytes differ (never overwrites or silently skips different contents).
   - Any other HTTP/network result fails the job visibly; temporary files are removed in `finally`.
   - `.snupkg` files are never skipped; each is pushed separately and any error fails the job. If a symbol package was already pushed, the recovery job fails visibly rather than using `--skip-duplicate`.
5. The `release` job is skipped on non-tag refs, so after recovery completes: run the published-package smoke test (`scripts/smoke-test-published.ps1 -Version X.Y.Z`), verify all three NuGet packages/README/license/symbols, then create or update the **draft** GitHub Release manually from the original tag-run artifacts (`packages` and `sbom`, plus flat `SHA256SUMS.txt`) and publish it only after the site, Worker and live-checkout gates pass (`gh release edit vX.Y.Z --draft=false --latest`). Do not move/delete the tag or republish already-published bytes.

**Legal and copy gate + archive.** `verify` runs `scripts/check-copy-consistency.py --self-test` and the plain checker: legal document versions/effective labels and hashes (terms, Commercial License, Small Business License, LICENSE.md, CLA), config/wrangler version equality (`2027-01-01`), checkout and commercial-license summary versions, retired-license ban (with historical version-scope allowlist and CHANGELOG excluded), license-model content (Small Business, USD 1,000,000, Annual Gross Revenue, Affiliates, pricing), README absolute links, LicenseId wording, seller/claim/price/TFM rules and archive current checks when `--archive` is supplied. `scripts/legal-archive.py --self-test` covers snapshot/verify fixtures and legacy `community-license` entries; snapshot/verify the private archive after final legal texts and hashes. Never edit or delete archived files; archived `community-license/2026-12-27` remains immutable and hash-checked while new snapshots cover terms, Commercial License and Small Business License.

**SBOM.** `verify` restores the pinned `CycloneDX` .NET tool (version 6.3.2, from `dotnet-tools.json`), generates CycloneDX 1.6 JSON from the restored dependency graph and validates it with `scripts/verify-sbom.py`: `BouncyCastle.Cryptography` is present and matches every nuspec dependency, test packages are absent, the package files are exactly the expected set, and no SBOM is packed inside a package. It covers runtime third-party packages only, is attached to the GitHub Release, is uploaded as the `sbom` workflow artifact, and is not embedded in the `.nupkg` files.

**Attestations.** Build provenance attestations (SLSA provenance v1, GitHub Actions build provenance, SLSA Build L2-equivalent; no higher-level claim is made) are created for the three `.nupkg` and three `.snupkg` files and stored in GitHub's repository attestation store, not inside the packages. `verify` self-verifies them with retries; `publish` repeats the verification as a hard gate before `NuGet/login`. Release actions in `release.yml` are pinned to commit SHAs, checkouts use `persist-credentials: false`, and each job has least-privilege permissions (`verify`: `contents: read`, `id-token: write`, `attestations: write`; `publish`: `contents: read`, `actions: read`, `id-token: write`, `attestations: read` (`actions: read` enables `gh run download` for `resume_run_id` recovery); `release`: `contents: write`). NuGet author package signing is not configured.

**Local verification.** Run `python scripts/check-copy-consistency.py --self-test`, `python scripts/check-copy-consistency.py`, `python scripts/legal-archive.py --self-test`, all tests on each target framework (301/301/301 = 903, plus optional net11.0 302), Worker tests (`npm test`, 48 tests) and `npm audit --omit=dev --audit-level=high`, then `scripts/pack.ps1`, `scripts/verify-packages.ps1` (or `-SkipPublicUrlCheck` for layout-only checks), local smoke `scripts/smoke-test-published.ps1 -Version X.Y.Z -Source artifacts`, `dotnet tool restore`, the `CycloneDX` generation command, `scripts/verify-sbom.py` and `scripts/changelog-notes.py X.Y.Z --check` locally before tagging. Run `actionlint` on `.github/workflows/*.yml` after workflow changes.

## Manual publish (fallback)

```bash
export NUGET_API_KEY="your-short-lived-key"
pwsh -NoProfile -File scripts/publish.ps1 -ApiKey "$NUGET_API_KEY"
```

On Windows PowerShell 5.1, use `$env:NUGET_API_KEY = "..."` and `powershell -ExecutionPolicy Bypass -File scripts\publish.ps1 -ApiKey $env:NUGET_API_KEY`.

The script first verifies the packages, then pushes every `.nupkg` with `--no-symbols` and then every `.snupkg` separately (pass `-SkipSymbols` to skip symbol packages). It does **not** use `--skip-duplicate`; an existing version fails visibly instead of being silently skipped. Use this fallback to finish remaining packages from the same workflow run artifacts if the workflow-based **Partial-publish recovery** (`resume_run_id`) cannot be used, and never push an already-published package again. Never leave the API key in shell history, scripts or repository files; delete it on nuget.org after use.

## Rules

- **Never overwrite or republish an existing version.** NuGet versions are immutable. If a bug ships, bump the patch version and publish again; optionally unlist the bad version. For a licensing-model change, deprecate the old version with reason **Other** and a message pointing to the new version; never delete or alter old packages/tags.
- Do not delete tags or move them to another commit; create a new patch tag instead.
- Keep the version in `CHANGELOG.md`, git tag, GitHub Release and NuGet identical. Keep the legal document version/date, `config.js`, `wrangler.toml`, legal docs and archive snapshots synchronized.
- Never auto-publish the GitHub Release from the workflow; the draft is published manually only after NuGet, Pages, Worker and live-checkout verification.
- Do not delete the 1.1.0 license history or rewrite archived files; do not add references to the retired 1.1.0 license back to current public copy, packages or legal docs.
- Do not include secrets, generated `bin/`, `obj/` or internal documents in commits or packages. `scripts/verify-packages.ps1` checks package layout (DLLs, XML docs, README, LICENSE files including `licenses/LICENSE-SMALL-BUSINESS.md` and `licenses/LICENSE-COMMERCIAL.md` with no retired 1.1.0 license asset, icon, third-party notices, symbols) and the expected `<VersionPrefix>` package filenames.
- Internal documents (`docs/release/`, `docs/sales/`, `docs/audit-and-plan.md`, `docs/implementation-plan.md`) are git-ignored and must never be published.
- Mark security fixes in `CHANGELOG.md` and follow `SECURITY.md` for advisories and customer notification.

## Prefix reservation (optional, after first publish)

Send an email to `account@nuget.org` with your nuget.org owner display name and request reservation of `WebBotAuth*` (which covers `WebBotAuth` as well as `WebBotAuth.*` such as `WebBotAuth.HttpClient` and `WebBotAuth.AspNetCore`). Explain that you maintain all three packages with consistent author, license file and README. There is no guarantee of approval; the release process does not depend on it. See https://learn.microsoft.com/en-us/nuget/nuget-org/id-prefix-reservation.

## Landing page release

`site/` is a static site deployed by `.github/workflows/pages.yml`. Deployment is a manual `workflow_dispatch` gated by the copy/legal consistency checker (`scripts/check-copy-consistency.py`); keep it manual so copy and legal changes are reviewed and pass the checker before publication.

**Price/SKU changes:**
- Create a **new** Paddle price ID (never edit an existing price) and make the Worker and site accept both old and new IDs before switching checkout.
- Keep old price IDs allowlisted for grandfathered renewals and give at least 30 days' notice before any renewal price change.
- Update affected copy/constants in the same commit, run `python scripts/check-copy-consistency.py --self-test` and `python scripts/check-copy-consistency.py`, then deploy the landing page manually via `workflow_dispatch`.

Before deploying the landing page:

1. Legal documents were finalized for version **`2027-01-01`** (`termsVersion` / `licenseVersion` = `2027-01-01` in `site/assets/config.js`). After any change to `site/terms.html` or `LICENSE-COMMERCIAL.md` (and when updating `LICENSE-SMALL-BUSINESS.md` labels), update the document version/date, run `pwsh -NoProfile -File scripts/update-legal-hashes.ps1` (or `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/update-legal-hashes.ps1`) to refresh `termsHash` / `licenseHash` in `site/assets/config.js` (the script verifies all three legal documents' version/effective labels match `config.js` first), and re-run the copy/legal checker and link/placeholder checks. Domain `webbotauth.codeblinders.dev`, seller details, emails (`sales@`, `support@`, `security@`, `privacy@`, `conduct@codeblinders.dev`), GitHub owner `ald3nte`, `RepositoryUrl` and `PackageProjectUrl` are already filled. The legal pages no longer display a draft notice (finalized version `2027-01-01`).
   - In `Directory.Build.props`, update the licence contact text if needed; author/copyright details are filled.
   - Keep the license model synchronized: `site/pricing.html` (Small Business free, Commercial Standard $199/year per legal entity, Commercial Enterprise from $899/year, USD 1,000,000 Annual Gross Revenue threshold and Affiliates), `site/faq.html` (`#license-fit`), `site/commercial-license.html` (Small Business and Commercial sections plus its required `Version: YYYY-MM-DD` label), `site/checkout.html` (visible `2027-01-01` Terms/Commercial License versions), and no wording from the retired 1.1.0 license in live HTML/meta/OG.
2. Paddle Billing is configured live in `site/assets/config.js`: `paddle.environment` is `production`, `paddle.clientToken` is a `live_...` client-side token and `paddle.priceId` matches `STANDARD_PRICE_ID` in `infra/paddle-worker/wrangler.toml` (Commercial Standard, 199 USD/year). Because the config and hashes are set, the Buy buttons are shown and the checkout page enables payment only after all three checkboxes (`#purchaser-confirm`, `#accept-terms` and `#consumer-consent`) are ticked; the neutral "temporarily unavailable" fallback stays hidden. If Paddle config is absent or invalid, Buy buttons stay hidden and that fallback is shown instead. The checkout page loads Paddle.js only on click, requires valid document versions plus SHA-256 hashes, and sends `terms_version`, `license_version`, `terms_hash`, `license_hash`, `accepted_at`, `checkout_reference`, `purchaser_confirmed`, `immediate_performance_consent` and `source` as Paddle `customData` on the transaction. Verify in Paddle that custom data appears on the created transaction/subscription and copy it into the license register (`TermsVersion`, `LicenseVersion`, `AcceptedAt`, hashes, `CheckoutReference`).
3. `site/CNAME` already contains `webbotauth.codeblinders.dev`. In Cloudflare DNS add a `CNAME` record `webbotauth` → `ald3nte.github.io` (DNS only / grey cloud), set the GitHub Pages custom domain to `webbotauth.codeblinders.dev` and enable HTTPS.
4. Run the copy/legal consistency gate and link check before deploying: `python scripts/check-copy-consistency.py --self-test` and `python scripts/check-copy-consistency.py` (the Pages workflow also runs the plain check before uploading the artifact, and CI runs both). Then run a link check over `site/` and verify there are no visible placeholders or draft notices left (`Select-String -Path site\*.html,site\assets\*.js -Pattern '\[[A-Z_]+\]|Draft - pending'`).
5. Deploy the landing page from Actions → **Deploy landing page to GitHub Pages** → Run workflow on `main`. Keep the workflow trigger as manual `workflow_dispatch` so copy and legal changes are reviewed and pass the checker before publication.
6. Deploy the Worker after site/legal changes so `wrangler.toml` versions (`TERMS_VERSION` / `LICENSE_VERSION` = `2027-01-01`) match `site/assets/config.js`, then verify `/health` and, for license-model releases, run the live checkout test described in step 7.8 before publishing the draft GitHub Release.
