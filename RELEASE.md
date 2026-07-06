# How to release

Releases are automated via GitHub Actions. Pushing a version tag triggers the workflow, which builds the fat jar and publishes a GitHub Release with it attached.

## Steps

### 1. Update the version in `pom.xml`

```xml
<version>1.2.0</version>
```

Follow [Semantic Versioning](https://semver.org/): `MAJOR.MINOR.PATCH`.

### 2. Commit the version bump

```bash
git add pom.xml
git commit -m "Release v1.2.0"
```

### 3. Tag the commit

```bash
git tag v1.2.0
```

### 4. Push the commit and tag

```bash
git push origin main
git push origin v1.2.0
```

### 5. Verify the release

Go to **Actions** on GitHub and confirm the `Release` workflow completes successfully. Then check the **Releases** page — the new release should be there with the fat jar (`ddptohue-1.2.0-jar-with-dependencies.jar`) attached and auto-generated release notes from commit history.

## What the workflow does

`.github/workflows/release.yml` runs on any `v*` tag push. It:

1. Checks out the code
2. Builds `target/ddptohue-*-jar-with-dependencies.jar` with `mvn package -DskipTests`
3. Creates a GitHub Release named after the tag with auto-generated notes
4. Attaches the fat jar as a downloadable release asset

## Notes

- The `GITHUB_TOKEN` used by the workflow is provided automatically by GitHub — no secrets need to be configured.
- Tagging any commit triggers a release, not just commits on `main`. Always tag from `main` unless hotfixing.
- If the workflow fails, delete the tag locally and on GitHub, fix the issue, and re-tag:

  ```bash
  git tag -d v1.2.0
  git push origin --delete v1.2.0
  ```
