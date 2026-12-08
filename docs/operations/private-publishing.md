# Private Package Publishing & Live Metrics Operations Guide

TrajectDB distributes containers, Python wheels, and TypeScript packages **strictly to private registries** via [`.github/workflows/publish-private.yml`](https://github.com/future-agi/trajectdb/blob/main/.github/workflows/publish-private.yml) and refreshes live adoption & health SVG badges via [`.github/workflows/metrics-badges.yml`](https://github.com/future-agi/trajectdb/blob/main/.github/workflows/metrics-badges.yml).

> **Fail-Closed Privacy Guarantee:**
> - **Containers:** Always publish to private GitHub Container Registry (`ghcr.io/<org>/trajectdb`) using `GITHUB_TOKEN`. Docker Hub pushes only when explicitly configured and must target a private Docker Hub repository.
> - **Python SDK:** Hard fail-closed host guard blocks `pypi.org`, `upload.pypi.org`, `test.pypi.org`, and `files.pythonhosted.org` (`exit 1`) so internal builds can never leak to public PyPI.
> - **TypeScript SDK:** Hard fail-closed manifest guard requires `"name": "@future-agi/trajectdb"`, `"registry": "https://npm.pkg.github.com"`, and `"access": "restricted"`.

---

## 1. Required GitHub Secrets & Repository Variables

Configure these in **GitHub Repository → Settings → Secrets and variables → Actions**:

| Name | Type | Target Registry | Required? | Purpose / Example |
| :--- | :---: | :--- | :---: | :--- |
| `GITHUB_TOKEN` | Built-in | GHCR + GitHub Packages NPM + Releases | Automatic | Private `ghcr.io` push, `@future-agi/trajectdb` NPM publish, and metrics API queries |
| `DOCKERHUB_USERNAME` | Secret | Private Docker Hub | Optional | Docker Hub account/org username; enables dual-push alongside GHCR |
| `DOCKERHUB_TOKEN` | Secret | Private Docker Hub | Optional | Scoped Docker Hub Read/Write PAT |
| `DOCKERHUB_REPO` | Variable | Private Docker Hub | Optional | Explicit private repo slug (`<org>/trajectdb`); defaults to `<DOCKERHUB_USERNAME>/trajectdb` |
| `PRIVATE_PYPI_URL` | Secret | GCP Artifact Registry / Devpi / Cloudsmith / GitLab | Optional | Private HTTPS upload endpoint, e.g. `https://<region>-python.pkg.dev/<project>/<repo>/` |
| `PRIVATE_PYPI_TOKEN` | Secret | Private Python Registry | Optional | Registry upload token (or base64 JSON key for GCP Artifact Registry) |
| `PRIVATE_PYPI_USERNAME` | Variable | Private Python Registry | Optional | Twine username (defaults to `__token__`; set to `_json_key_base64` for GCP SA keys) |

---

## 2. Triggering Private Releases & Dry-Runs

### Validate End-to-End Without Pushing (`dry_run: true`)

Go to **Actions → Publish Private Packages → Run workflow** with `dry_run = true` (default). This builds multi-arch `linux/amd64,linux/arm64` containers, runs `python3 -m build` + `twine check`, compiles TypeScript `.d.ts`/`.js`, runs `npm pack --dry-run`, and validates all fail-closed privacy guards without pushing artifacts.

### Publish on Version Tag (`v*.*.*`)

```bash
git tag -a v1.11.0 -m "Release v1.11.0"
git push origin v1.11.0
```

Tag pushes automatically:
1. Build and push signed multi-arch `linux/amd64,linux/arm64` OCI images with SBOM & SLSA provenance to `ghcr.io/<org>/trajectdb:v1.11.0` (and private Docker Hub if configured).
2. Build `trajectdb-1.11.0-py3-none-any.whl` and `.tar.gz`, upload them to workflow artifacts / GitHub Release, and publish to `PRIVATE_PYPI_URL` (if configured).
3. Compile `sdk/typescript/dist/` and publish `@future-agi/trajectdb@1.11.0` privately to `https://npm.pkg.github.com` (`access: restricted`).

---

## 3. Private Registry Installation Commands

### Docker / OCI Container (Private GHCR or Private Docker Hub)

```bash
# Authenticate to GitHub Container Registry (PAT with read:packages)
echo "$GH_PAT" | docker login ghcr.io -u <github-username> --password-stdin

# Pull multi-arch image (amd64 & arm64)
docker pull ghcr.io/future-agi/trajectdb:v1.11.0

# Or pull from private Docker Hub (when configured)
docker login -u <dockerhub-username>
docker pull <private-org>/trajectdb:v1.11.0
```

### Python SDK (`trajectdb` from Private Registry or GitHub Release Wheel)

```bash
# Option A: Install from GCP Artifact Registry (after `gcloud auth application-default login` + keyrings.google-artifactregistry-auth)
pip install --index-url "https://<region>-python.pkg.dev/<project>/<repo>/simple/" trajectdb==1.11.0

# Option B: Install from private PyPI / Cloudsmith / Devpi with scoped token
pip install --index-url "https://__token__:${PRIVATE_PYPI_TOKEN}@<private-pypi-host>/simple/" trajectdb==1.11.0

# Option C: Install directly from a private GitHub Release wheel
gh release download v1.11.0 -p "trajectdb-*.whl" --repo future-agi/trajectdb
pip install ./trajectdb-1.11.0-py3-none-any.whl
```

### TypeScript / Node.js SDK (`@future-agi/trajectdb` from GitHub Packages NPM)

Add the following to your project `.npmrc` (never commit raw tokens):

```ini
@future-agi:registry=https://npm.pkg.github.com
//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}
```

Then install privately:

```bash
export NODE_AUTH_TOKEN="<github-pat-with-read-packages>"
npm install @future-agi/trajectdb@1.11.0
```

---

## 4. Automated Live Download & Telemetry Metrics Badges

[`.github/workflows/metrics-badges.yml`](https://github.com/future-agi/trajectdb/blob/main/.github/workflows/metrics-badges.yml) runs daily (`03:17 UTC`), on every published GitHub Release, and via manual `workflow_dispatch`:

- Queries GitHub Releases (`/repos/<owner>/<repo>/releases`) for cumulative binary & wheel download counts.
- Queries GitHub Packages API for published container (`ghcr.io`) and private NPM (`@future-agi/trajectdb`) versions.
- Queries Docker Hub pull counts when `DOCKERHUB_REPO` / `DOCKERHUB_USERNAME` is configured (authenticating via JWT for private repositories).
- Counts live Rust `#[test]` functions across `src/` and `tests/`.
- Renders Future AGI Unify-styled SVGs into `docs/assets/metrics/` (`downloads.svg`, `docker-pulls.svg`, `packages.svg`, `tests.svg`) and commits updates with `[skip ci]` only when values change — so README metrics stay accurate even on private repositories where third-party badge services like Shields.io cannot read repository stats.

### Refreshing Brand & Benchmark Visual Assets

All marketing visuals in `docs/assets/` are generated deterministically by [`scripts/generate_brand_assets.py`](https://github.com/future-agi/trajectdb/blob/main/scripts/generate_brand_assets.py):

```bash
# Regenerate default brand visuals & badges
uv run scripts/generate_brand_assets.py

# Refresh benchmark charts automatically from a 200x (10.34M-span) benchmark report JSON
uv run scripts/generate_brand_assets.py --bench-json path/to/report_200x.json --skip-gif
```
