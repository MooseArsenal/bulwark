# Releasing Bulwark

## One-time setup

1. **Push the repo to GitHub** under `MooseArsenal/bulwark` (public).

2. **Enable GitHub Actions** — Settings → Actions → General → allow workflows.

3. **Allow Actions to write packages & contents** —
   Settings → Actions → General → Workflow permissions →
   select **Read and write permissions**.

4. **(First release only) make the GHCR package public** so anyone can
   `docker pull` it without auth: after the first release runs, go to
   your profile → Packages → `bulwark-cli` → Package settings →
   Change visibility → Public.

## Cutting a release

Releases are tag-driven. To ship `v2.1.2`:

1. Set the version in `backend/app/__init__.py` (`__version__`) and
   `frontend/package.json` to `2.1.2` and merge that.
2. Tag and push:

```bash
git tag v2.1.2
git push origin v2.1.2
```

The `release.yml` workflow then automatically:
- builds the lean CLI image for amd64 + arm64
- pushes it to `ghcr.io/moosearsenal/bulwark-cli` tagged `v2.1.2`, `v2`, and `latest`
- force-moves the `v2` git tag so `uses: MooseArsenal/bulwark@v2` resolves here
- creates a GitHub Release with auto-generated notes

## Publishing the Action to the GitHub Marketplace

`action.yml` is Marketplace-ready (it has a `name`, `description`, and
`branding`). To list it — a one-time step, then re-confirmed on each release:

1. Push a release tag (above). GitHub detects the `action.yml` at the repo root.
2. On the **Release** page for that tag, tick **"Publish this Action to the
   GitHub Marketplace"**, accept the developer agreement (first time only), and
   pick a primary + secondary category (e.g. *Security*, *Continuous
   integration*).
3. The name must be unique across the Marketplace; if "Bulwark" is taken, adjust
   the `name:` in `action.yml` before releasing.
4. Consumers then use `uses: MooseArsenal/bulwark@v2`. The `v2` tag tracks the
   latest `v2.x`, so they get non-breaking updates automatically.

## Versioning

Use semver: `vMAJOR.MINOR.PATCH`.
- Patch (`v2.1.2`) — bug fixes, no interface change
- Minor (`v2.2.0`) — new scan profiles / flags, backward compatible
- Major (`v3.0.0`) — breaking changes to flags or output format

The major Action tag (`v2`) always tracks the latest `v2.x`, so consumers
pinning `@v2` get non-breaking updates automatically. Breaking changes go to
the next major and consumers opt in by changing their `uses:` line.

## Verifying a release

```bash
# Pull and smoke-test the published image
docker run --rm ghcr.io/moosearsenal/bulwark-cli:latest --version
docker run --rm ghcr.io/moosearsenal/bulwark-cli:latest scan example.com --profile headers --fail-on never
```
