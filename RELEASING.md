# Releasing toolcanary

Releases go to PyPI through `.github/workflows/release.yml` using Trusted Publishing (GitHub OIDC).
No PyPI API token is created or stored.

## One-time setup

1. **PyPI pending publisher.** Signed in at pypi.org, open *Your account → Publishing → Add a new
   pending publisher → GitHub*, and enter:
   - PyPI project name: `toolcanary`
   - Owner: `arvindrajut`
   - Repository name: `toolcanary`
   - Workflow name: `release.yml`
   - Environment name: `pypi`
2. **TestPyPI (optional dry run).** Do the same at test.pypi.org, with environment name `testpypi`.
3. **GitHub environments.** In the repo, *Settings → Environments*, create `pypi` and `testpypi`.
   For `pypi`, add yourself as a required reviewer, so every real publish waits for a click.

A pending publisher reserves nothing until the first successful upload, so do the first release soon
after setting it up.

## Each release

1. Set `version` in `pyproject.toml`, commit and push to `main`.
2. Optional dry run: *Actions → release → Run workflow*. It tests, builds and uploads to TestPyPI.
3. Tag and push: `git tag v<version> && git push origin v<version>`.
4. Approve the `pypi` environment deployment in the Actions run.
5. Check: `pip install toolcanary==<version> && toolcanary demo`.

PyPI never accepts the same version twice, so a failed or wrong upload needs a new version number.
