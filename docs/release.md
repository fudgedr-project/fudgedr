# Release runbook

Maintainer procedure for publishing `fudgectl` releases and updating the
Homebrew tap. See [ADR-0034](../../spec/decisions/0034-embedded-release-host-binaries.md)
and [ADR-0035](../../spec/decisions/0035-release-distribution-and-homebrew-tap.md).

## Version bump and local rehearsal

1. Bump `const Version` in `internal/buildinfo/version.go` in a release PR and
   merge it to `main`. The release tag, source constant, and built
   `fudgectl --version` must all match; the workflow fails closed on any
   mismatch.
2. Rehearse locally on the release commit:

   ```sh
   make -C fudgedr release-smoke RELEASE_VERSION=<X.Y.Z>
   make -C fudgedr release-package RELEASE_VERSION=<X.Y.Z>
   python3 fudgedr/scripts/build_release.py verify \
     --version <X.Y.Z> --output-dir build/release
   ```

   `release-package` writes four deterministic tarballs, `checksums.txt`, and
   `sbom.cdx.json` under `fudgedr/build/release/` (gitignored). Do not commit
   generated assets.

## Tag and publish

1. Create and push an annotated tag on the merged release commit:

   ```sh
   git tag -a v<X.Y.Z> -m "v<X.Y.Z>"
   git push origin v<X.Y.Z>
   ```

   Tags are immutable. Never move, delete, or reuse a release tag.
2. `.github/workflows/release.yml` runs on `v*` tag pushes and rejects any tag
   that does not match stable `vX.Y.Z`; the tagged commit must be on `main`:
   - `build`: validates the tag/version match, runs `make release-smoke`,
     builds and verifies the four artifacts, and uploads them as a workflow
     artifact.
   - `smoke`: native macOS Intel and Linux amd64/arm64 runners verify checksums
     and archive entries, run `fudgectl --version` and `--json --version`,
     scaffold a demo project, assert `env.production.sh` mode `0600`, check
     `LICENSE` and `THIRD_PARTY_NOTICES.md`, and upload the verified archive
     digest for each platform.
   - `smoke-static`: verifies the `darwin/arm64` tarball checksum, archive
     entries, Mach-O arm64 header, and Go build metadata on Ubuntu. While
     GitHub-hosted macOS arm64 runners are capacity-constrained, run the
     `darwin/arm64` smoke checks locally on an arm64 Mac before publication.
   - `attest`: re-verifies the artifacts statically and binds the smoke result
     digests, refuses an existing release, and attests all four tarballs,
     `checksums.txt`, and `sbom.cdx.json` with GitHub OIDC build provenance.
   - `publish`: re-verifies artifacts and smoke digests, re-checks the tag and
     commit on `main`, refuses an existing release, creates a draft release,
     uploads missing assets without `--clobber`, verifies remote asset
     names/digests, and publishes.
3. If the workflow fails before publication, fix forward with a new patch
   version; do not rewrite the tag or re-upload assets. If a published release
   is bad, publish a new version and update the formula; never replace existing
   assets.

## Verify published artifacts

```sh
gh release download v<X.Y.Z> --repo fudgedr-project/fudgedr --dir release-assets
cd release-assets
shasum -a 256 -c checksums.txt          # Linux: sha256sum -c checksums.txt
tar -tzf fudgectl_<X.Y.Z>_<os>_<arch>.tar.gz
gh attestation verify --repo fudgedr-project/fudgedr \
  fudgectl_<X.Y.Z>_linux_amd64.tar.gz
jq '.components | length' sbom.cdx.json
```

Confirm the SBOM includes the main Go module, Go dependencies, all four
artifacts with SHA-256 and OS/arch, and the embedded `fudge` and `restic`
payloads with versions, uncompressed/gzip SHA-256 values, and licenses.

## Update the Homebrew tap

The tap lives at `fudgedr-project/homebrew-tap` (tap name
`fudgedr-project/tap`). The first release formula update is manual; do not
auto-merge.

1. Copy the four SHA-256 values from the published `checksums.txt` into
   `Formula/fudgectl.rb` along with the release URLs:

   ```text
   https://github.com/fudgedr-project/fudgedr/releases/download/v<X.Y.Z>/fudgectl_<X.Y.Z>_<os>_<arch>.tar.gz
   ```

   Keep `version`, `license "Apache-2.0"`, `install` (`bin.install "fudgectl"`,
   `doc.install "LICENSE", "THIRD_PARTY_NOTICES.md"`), `caveats`, and `test`
   unchanged unless the release contract changes. Do not add `livecheck`,
   `depends_on "uc"`, `openssh`, or a source-build formula in phase 1.
2. Open a PR in the tap repository. Tap CI runs
   `brew audit --strict --online fudgedr-project/tap/fudgectl`,
   `brew install`, `brew test`, `brew list`, and `brew uninstall` on macOS
   Intel/Apple Silicon and Linux amd64/arm64.
3. Merge manually after tap CI is green. Verify a clean install on each
   platform, `brew test fudgectl`, `LICENSE`/`THIRD_PARTY_NOTICES.md` presence,
   and that `brew uninstall fudgectl` removes only the CLI and docs. Confirm
   `brew upgrade fudgectl` leaves user config and scaffolded projects untouched.

## Tap update automation (after the first manual formula release)

1. Create a GitHub App scoped only to `fudgedr-project/homebrew-tap` with
   `contents: write` and `pull_requests: write`; install it on the tap
   repository.
2. Store the App ID and private key as secrets in `fudgedr-project/fudgedr`
   (for example `TAP_APP_ID` and `TAP_APP_PRIVATE_KEY`). The release automation
   mints a short-lived installation token, updates the four URLs/SHA-256 values
   from `checksums.txt`, and opens a PR to the tap. It never auto-merges; tap CI
   must pass.
3. Rotate the App private key periodically: generate a new key in the App
   settings, update the repository secret, verify the next tap PR, then revoke
   the old key. If the App is compromised, revoke the key, uninstall the App,
   and fall back to the manual formula update procedure.
4. Test the automation on the next patch release before relying on it, and keep
   the manual procedure as the fallback.

## Revisiting `homebrew-core`

Stay tap-only until the project meets core criteria: an OSI-approved license
with notices passing `brew audit`, stable immutable tagged releases, a
source-build formula or portable build path (including offline embedded asset
generation and pinned restic resources), a working `livecheck`, CI on the
supported macOS/Linux matrix, and Homebrew notability thresholds. Revisit core
only after those are satisfied; binary-only tap artifacts are not core-eligible.
