# Contributing to WebBotAuth

Thank you for considering a contribution.

## Issues and ideas

Bug reports, documentation fixes and feature suggestions are welcome through GitHub Issues and Discussions. Search existing issues first and follow the templates. For security issues, follow [`SECURITY.md`](SECURITY.md) — never open a public issue.

## Pull requests and licensing

WebBotAuth is distributed under a dual license (the Small Business License and the Commercial License). To keep that possible, every contributor must have the right to grant the project permission to distribute the contribution under both licenses (and future versions of them, as stated in [`CLA.md`](CLA.md)).

Before a code or documentation pull request can be merged, you must:

1. Agree to the contribution terms in [`CLA.md`](CLA.md) (individual CLA; contact us for corporate contributions).
2. Ensure the contribution is your original work or is compatible with the project's licenses, and include attribution for third-party code.
3. Follow the Developer Certificate of Origin (DCO): sign off commits with `git commit -s`.

We may decline contributions (for example if they conflict with the licensing model, security design or maintenance capacity). Do not open a PR containing code you cannot license to the project under both Small Business and Commercial terms.

**Until the CLA process is operational (tracked internally), code pull requests may be deferred.** Issues and reproduction reports are welcome at any time.

## Development

Prerequisites: .NET SDK 10 (builds and tests the `net8.0`, `net9.0` and `net10.0` targets; the .NET 8, 9 and 10 runtimes are required to run the tests).

```bash
dotnet build WebBotAuth.sln -c Release
dotnet test tests/WebBotAuth.Tests/WebBotAuth.Tests.csproj --nologo -v q
dotnet run --project samples/WebBotAuth.LocalDemo
pwsh -NoProfile -File scripts/pack.ps1
pwsh -NoProfile -File scripts/verify-packages.ps1 -SkipPublicUrlCheck
```

Until `RepositoryUrl` and `PackageProjectUrl` are set in `Directory.Build.props`, run `verify-packages.ps1` with `-SkipPublicUrlCheck` for a local layout check. Release/publish verification runs without that switch and refuses to proceed until the real URLs are configured. On Windows PowerShell 5.1, replace `pwsh -NoProfile -File` with `powershell -ExecutionPolicy Bypass -File`.

Guidelines:

- Add tests for behavior changes; keep all tests green on every target framework (`net8.0`, `net9.0` and `net10.0`).
- Follow TDD where practical: write a failing test first, then the minimal fix.
- Keep public API changes deliberate; add XML docs and update README/guides when behavior changes.
- Do not add new runtime dependencies without discussing it in an issue first.
- Do not include secrets, private keys, customer data or generated `bin/`, `obj/`, `artifacts/` in commits.
- Documentation and comments in code are English.

## Specification tracking

The tracked IETF draft, conformance matrix, tolerances, test-vector mapping and revision checklist live in [`docs/spec-tracking.md`](docs/spec-tracking.md).

Maintenance process: a weekly 15-minute watch of public sources (the datatracker document-change feed for `draft-ietf-webbotauth-httpsig-protocol`, the draft GitHub repository and the Web Bot Auth WG mailing list), with new revisions or relevant issues triaged within 14 days. Only public sources are used; no credentials, tokens or paid access are requested. Tracking labels are `spec` and `spec:draft-02` (created by the maintainer in GitHub; not repo files).
