# Releasing WebBotAuth packages

This runbook describes how to build, verify, sign and publish the three NuGet packages (`WebBotAuth`, `WebBotAuth.HttpClient`, `WebBotAuth.AspNetCore`).

## Prerequisites

- .NET SDK 10 (builds the `net8.0`, `net9.0` and `net10.0` targets; the .NET 8, 9 and 10 runtimes are required to run the tests).
- PowerShell 7+ (`pwsh`) on Windows, Linux or macOS (Windows PowerShell 5.1 also works with `powershell -ExecutionPolicy Bypass -File`).
- A nuget.org account with 2FA, owner of the packages, and a configured **Trusted Publishing** policy (recommended) or an API key with a maximum 30-day lifetime as fallback.
- Real `RepositoryUrl` and `PackageProjectUrl` set in `Directory.Build.props`, and all placeholders in `README.md`, community files and `site/` replaced. `verify-packages.ps1` fails closed on missing/placeholder URLs unless you pass `-SkipPublicUrlCheck` for a layout-only pre-release check; `publish.ps1` never skips this check.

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
5. Dry-run the workflow before a real release: Actions → **Release NuGet packages** → Run workflow (on `main`) → set `publish` to `false`. The `verify` job runs without any environment: it runs tests, packs and verifies packages without logging in or pushing. Only the `publish` job uses the `release` environment, whose deployment policy allows only `v*` tags, so a dry-run on `main` never enters it. Real releases are triggered by pushing a `vX.Y.Z` tag (or by dispatching the workflow on that tag ref with `publish` set to `true`); dispatching on `main` with `publish=true` is intentionally rejected by the environment protection rules.

If Trusted Publishing cannot be configured before the first package exists, fall back to a manual push with a short-lived API key (scope: push new packages and package versions, glob `WebBotAuth*`, expiry ≤ 30 days). Remove the key after publishing, then fix Trusted Publishing for later versions.

## Steps for a new version

1. Decide the version (SemVer: patch/minor/major, optional `-preview.N` suffix) and update `<VersionPrefix>` in `Directory.Build.props`.
2. Update `CHANGELOG.md`: move Unreleased items into a new version section headed exactly `## [X.Y.Z] - <date>` (the version must match `<VersionPrefix>`). The release workflow fails before packing when the tag does not match `VersionPrefix` or when `CHANGELOG.md` has no non-empty `## [X.Y.Z]` section. The GitHub Release notes are extracted from that section only, with a footer linking the NuGet packages, the SBOM filename and the `gh attestation verify` command.
3. Update affected documentation in `docs/guides/` and `README.md`.
4. Run locally:

   ```bash
   dotnet build WebBotAuth.sln -c Release
   dotnet test tests/WebBotAuth.Tests/WebBotAuth.Tests.csproj --nologo -v q
   pwsh -NoProfile -File scripts/pack.ps1
   pwsh -NoProfile -File scripts/verify-packages.ps1
   dotnet run --project samples/WebBotAuth.LocalDemo
   ```

   Expected: build with 0 warnings/errors, 301/301/301 tests on `net8.0`, `net9.0` and `net10.0` (903 total), packages containing three target-framework asset sets (`lib/net8.0`, `lib/net9.0`, `lib/net10.0` with matching nuspec dependency groups), `All packages verified.`, and the LocalDemo exiting with code 0. Before you set real `RepositoryUrl` and `PackageProjectUrl` in `Directory.Build.props`, pass `-SkipPublicUrlCheck` to `verify-packages.ps1` for a layout-only check; the full verification (and the publish script) refuses to proceed until real repository/project URLs are configured.

   The CI workflow also runs a separate `.NET 11` forward-compat job that is non-blocking initially (`continue-on-error: true`). It installs SDK 11 only and runs the opt-in `net11.0` test target (`-p:EnableNet11ForwardCompat=true`) against the `net10.0` assets, expecting 302/302 tests on the `net11.0` leg (301 shared tests plus the forward-compat assertion). It is not a package target; after one green cycle on `main`, remove `continue-on-error` and promote it to a required check.

5. Commit `release: vX.Y.Z` and create a tag:

   ```powershell
   git tag vX.Y.Z
   git push origin main --tags
   ```

6. The `release.yml` workflow runs three jobs. `verify` (no environment) runs the copy/legal consistency checker and its self-tests (so a drifted legal document or hash blocks publishing even from a tag), tests, the NuGet vulnerability audit, pack, package verification, SBOM generation and validation, build provenance attestation for the packages, attestation self-verification, and uploads the `packages` and `sbom` artifacts. `publish` is the only job that enters the `release` environment (policy: `v*` tags only); it re-verifies the downloaded packages and attestations, logs in via Trusted Publishing and pushes the `.nupkg` and `.snupkg` files. `release` runs only after `publish` succeeds and creates or updates the GitHub Release from the matching `CHANGELOG.md` section with the packages, SBOM and checksums. Watch all three jobs in the run.
7. Check the package pages on nuget.org: README, icon, license, versions and symbols.
8. Smoke-test the published packages from nuget.org in a clean folder with an isolated NuGet cache:

   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\smoke-test-published.ps1 -Version X.Y.Z
   ```

   The script creates a temporary directory outside the repository, points `NUGET_PACKAGES` at an isolated cache under that directory (it never clears or modifies the global NuGet cache), polls NuGet.org until all three packages report version `X.Y.Z` as indexed, creates a `net10.0` console project, adds `WebBotAuth`, `WebBotAuth.HttpClient` and `WebBotAuth.AspNetCore` at that version, builds and runs a sign/verify smoke program, and removes the temporary directory. For a local feed or dry run, pass `-Source artifacts` (uses the local packages and skips the NuGet.org indexing poll). Use `-TimeoutSeconds` if NuGet indexing needs a longer wait.

9. If this is the first release: send the prefix reservation request (below).
10. Announce significant releases; patch releases usually need no announcement.

## Release integrity & verification

**Dry-run.** Actions → **Release NuGet packages** → Run workflow on `main` with `publish` set to `false`. Only `verify` runs: copy/legal consistency checker and self-tests, tests, NuGet vulnerability audit, pack, package verification, SBOM generation and validation, build provenance attestation creation, attestation self-verification and artifact upload. `publish` and `release` are skipped, so the `release` environment is not entered, no package is pushed to nuget.org and no GitHub Release is created. A dry-run still creates attestations for the dry-run package digests in the repository's GitHub attestation store. Download the `packages` and `sbom` artifacts from the run and verify the packages locally:

```bash
for f in artifacts/*.nupkg artifacts/*.snupkg; do
  gh attestation verify "$f" --repo ald3nte/WebBotAuth \
    --signer-workflow ald3nte/WebBotAuth/.github/workflows/release.yml
done
```

**Automatic GitHub Release.** A `v*` tag push (or a dispatch on a `v*` tag with `publish=true`) runs `release` only after `publish` succeeds. Notes come from the exact `CHANGELOG.md` section for `<VersionPrefix>` plus a footer; the release attaches the three `.nupkg`, three `.snupkg`, `webbotauth-X.Y.Z.cdx.json` and `SHA256SUMS.txt`. GitHub Release assets are uploaded flat by basename (the SBOM is `webbotauth-X.Y.Z.cdx.json`, not `sbom/webbotauth-X.Y.Z.cdx.json`; locally the generated file is `artifacts/sbom/webbotauth-X.Y.Z.cdx.json`), and `SHA256SUMS.txt` lists only those flat asset names, so `sha256sum -c SHA256SUMS.txt` passes in a directory containing the downloaded release assets. Tags containing `-` are marked as prereleases. Unrelated runs do not modify existing releases; `v1.0.0` is not rewritten.

**Rerun semantics.** Rerunning a failed run is safe: `verify` rebuilds and re-attests the same package digests, `publish` pushes with `--skip-duplicate`, and `release` edits the existing release notes and re-uploads assets with `--clobber`. Because `release` depends on `publish`, a blocked or rejected `release` environment leaves no GitHub Release.

**SBOM.** `verify` restores the pinned `CycloneDX` .NET tool (version 6.3.2, from `dotnet-tools.json`), generates CycloneDX 1.6 JSON from the restored dependency graph and validates it with `scripts/verify-sbom.py`: `BouncyCastle.Cryptography` is present and matches every nuspec dependency, test packages are absent, the package files are exactly the expected set, and no SBOM is packed inside a package. It covers runtime third-party packages only, is attached to the GitHub Release, is uploaded as the `sbom` workflow artifact, and is not embedded in the `.nupkg` files.

**Attestations.** Build provenance attestations (SLSA provenance v1, GitHub Actions build provenance, SLSA Build L2-equivalent; no higher-level claim is made) are created for the three `.nupkg` and three `.snupkg` files and stored in GitHub's repository attestation store, not inside the packages. `verify` self-verifies them with retries; `publish` repeats the verification as a hard gate before `NuGet/login`. Release actions in `release.yml` are pinned to commit SHAs, checkouts use `persist-credentials: false`, and each job has least-privilege permissions (`verify`: `contents: read`, `id-token: write`, `attestations: write`; `publish`: `contents: read`, `id-token: write`, `attestations: read`; `release`: `contents: write`). NuGet author package signing is not configured.

**Local verification.** Run `python scripts/check-copy-consistency.py --self-test` and `python scripts/check-copy-consistency.py`, all tests on each target framework, then `scripts/verify-packages.ps1`, `dotnet tool restore`, the `CycloneDX` generation command, `scripts/verify-sbom.py` and `scripts/changelog-notes.py X.Y.Z --check` locally before tagging.

## Manual publish (fallback)

```bash
export NUGET_API_KEY="your-short-lived-key"
pwsh -NoProfile -File scripts/publish.ps1 -ApiKey "$NUGET_API_KEY"
```

On Windows PowerShell 5.1, use `$env:NUGET_API_KEY = "..."` and `powershell -ExecutionPolicy Bypass -File scripts\publish.ps1 -ApiKey $env:NUGET_API_KEY`.

The script first verifies the packages, then pushes every `.nupkg` and `.snupkg` in `artifacts/` with `--skip-duplicate`. Never leave the API key in shell history, scripts or repository files; delete it on nuget.org after use.

## Rules

- **Never overwrite or republish an existing version.** NuGet versions are immutable. If a bug ships, bump the patch version and publish again; optionally unlist the bad version.
- Do not delete tags or move them to another commit; create a new patch tag instead.
- Keep the version in `CHANGELOG.md`, git tag, GitHub Release and NuGet identical.
- Do not include secrets, generated `bin/`, `obj/` or internal documents in commits or packages. `scripts/verify-packages.ps1` checks package layout (DLLs, XML docs, README, LICENSE files, icon, third-party notices, symbols).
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

1. Legal documents were finalized on 2026-12-27 (`termsVersion` / `licenseVersion` = `2026-12-27` in `site/assets/config.js`). After any change to `site/terms.html` or `LICENSE-COMMERCIAL.md`, update the document version/date, run `pwsh -NoProfile -File scripts/update-legal-hashes.ps1` (or `powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/update-legal-hashes.ps1`) to refresh `termsHash` / `licenseHash` in `site/assets/config.js`, and re-run the copy/legal checker and link/placeholder checks. Domain `webbotauth.codeblinders.dev`, seller details, emails (`sales@`, `support@`, `security@`, `privacy@`, `conduct@codeblinders.dev`), GitHub owner `ald3nte`, `RepositoryUrl` and `PackageProjectUrl` are already filled. The legal pages no longer display a draft notice (finalized version 2026-12-27).
   - In `Directory.Build.props`, update the licence contact text if needed; author/copyright details are filled.
2. Paddle Billing is configured live in `site/assets/config.js`: `paddle.environment` is `production`, `paddle.clientToken` is a `live_...` client-side token and `paddle.priceId` matches `STANDARD_PRICE_ID` in `infra/paddle-worker/wrangler.toml` (Commercial Standard, 199 USD/year). Because the config and hashes are set, the Buy buttons are shown and the checkout page enables payment only after all three checkboxes (`#purchaser-confirm`, `#accept-terms` and `#consumer-consent`) are ticked; the neutral "temporarily unavailable" fallback stays hidden. If Paddle config is absent or invalid, Buy buttons stay hidden and that fallback is shown instead. The checkout page loads Paddle.js only on click, requires valid document versions plus SHA-256 hashes, and sends `terms_version`, `license_version`, `terms_hash`, `license_hash`, `accepted_at`, `checkout_reference`, `purchaser_confirmed`, `immediate_performance_consent` and `source` as Paddle `customData` on the transaction. Verify in Paddle that custom data appears on the created transaction/subscription and copy it into the license register (`TermsVersion`, `LicenseVersion`, `AcceptedAt`, hashes, `CheckoutReference`).
3. `site/CNAME` already contains `webbotauth.codeblinders.dev`. In Cloudflare DNS add a `CNAME` record `webbotauth` → `ald3nte.github.io` (DNS only / grey cloud), set the GitHub Pages custom domain to `webbotauth.codeblinders.dev` and enable HTTPS.
4. Run the copy/legal consistency gate and link check before deploying: `python scripts/check-copy-consistency.py --self-test` and `python scripts/check-copy-consistency.py` (the Pages workflow also runs the plain check before uploading the artifact, and CI runs both). Then run a link check over `site/` and verify there are no visible placeholders or draft notices left (`Select-String -Path site\*.html,site\assets\*.js -Pattern '\[[A-Z_]+\]|Draft - pending'`).
5. Deploy the landing page from Actions → **Deploy landing page to GitHub Pages** → Run workflow on `main`. Keep the workflow trigger as manual `workflow_dispatch` so copy and legal changes are reviewed and pass the checker before publication.
