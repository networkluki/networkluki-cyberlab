# Native release builds

Build each target on its own operating system. The workflow uses Windows Server 2025 x64 with Python 3.14.10 and a Debian 13 amd64 container with its distribution Python 3.13. The Linux package records the builder's glibc baseline, so building on a newer distribution can produce a package requiring that newer glibc.

Use a new virtual environment and the lock file of the platform, `packaging/requirements-windows.txt` or `packaging/requirements-debian.txt`:

```text
python -m pip install --require-hashes -r packaging/requirements-windows.txt
python -m pip install --no-index --no-deps --no-build-isolation .
python tools/prepare_sources.py
python -m unittest discover -s tests -v
```

Then run the appropriate native build:

```text
python tools/build_release.py --target windows
python tools/build_release.py --target deb
```

Windows requires Inno Setup 6. Linux requires `dpkg-deb` and the Qt desktop libraries declared by the package. The package also depends on `ca-certificates`, because TLS checks and the HTTPS sources verify certificates against the system's CA store. The script refuses existing release/native outputs; use a fresh checkout for a repeat build. It never installs packages on the build host.

`tools/prepare_sources.py` downloads the exact third-party archives, checks pinned SHA-256 digests and prepares license materials. The release workflow retains these source archives alongside the installers. PyInstaller uses an onedir layout, keeping Qt/PySide shared libraries replaceable.

Each build executes the bundled application's isolated `--smoke-test NEW_REPORT_JSON` command. The workflow also runs `tools/verify_install.py` on disposable GitHub Actions runners: it installs the actual artifact, tests the installed app, and uninstalls it. The Linux installed check runs with the xcb platform under Xvfb. These CI installer checks are deliberately unavailable on ordinary workstations.

## Locked Python dependencies

The two lock files pin every Python package that a build installs, including PyInstaller's own dependencies and the `setuptools` build backend, by version and SHA-256. pip refuses a package that is missing from the file or has another digest, and source distributions are excluded. The second command then builds the project with the installed `setuptools` and without network access to a package index. pip itself, Debian's packages, the `debian:13-slim` image and Inno Setup are not locked by hash; the runner, Debian and the image registry supply them.

The direct inputs are `packaging/build-requirements.in` and the dependencies in `pyproject.toml`. After changing one of them, regenerate both files with [uv](https://docs.astral.sh/uv/) from the repository root, on any operating system:

```bash
uv pip compile pyproject.toml packaging/build-requirements.in --python-platform x86_64-pc-windows-msvc --python-version 3.14 --no-python-downloads --only-binary :all: --emit-build-options --generate-hashes -o packaging/requirements-windows.txt
uv pip compile pyproject.toml packaging/build-requirements.in --python-platform x86_64-manylinux_2_40 --python-version 3.13 --no-python-downloads --only-binary :all: --emit-build-options --generate-hashes -o packaging/requirements-debian.txt
```

uv keeps the versions already in the output file. Add `--upgrade-package <name>` to both commands to update one package, or `--upgrade` for all of them, and review the difference before committing it. Changing PyInstaller or Qt also requires the expected versions in `tools/build_release.py` and, for Qt, the pinned sources in `tools/prepare_sources.py`; `tests/test_release_tools.py` compares the lock files with `pyproject.toml` and `tools/build_release.py`.

To check that a lock file resolves for its target from another machine, download its packages into an empty directory:

```bash
python -m pip download --require-hashes --only-binary=:all: --platform win_amd64 --python-version 3.14 --implementation cp --abi cp314 --abi abi3 --abi none -r packaging/requirements-windows.txt -d <empty directory>
python -m pip download --require-hashes --only-binary=:all: --platform manylinux_2_34_x86_64 --platform manylinux2014_x86_64 --python-version 3.13 --implementation cp --abi cp313 --abi abi3 --abi none -r packaging/requirements-debian.txt -d <empty directory>
```

pip evaluates platform conditions for the machine it runs on, so on Linux the first command does not report a missing Windows-only dependency. uv resolves those for the target platform.

## Automatic tests

`.github/workflows/tests.yml` runs the test suite for every pull request and every push to `main`, on Windows Server 2025 and in the Debian 13 container, with the same lock files and system packages as the release workflow. It has read-only access to the repository, uses no secrets, and neither builds installers nor publishes anything.

## Release workflow

The publishing job requires both installer verification reports, uploads a draft release, and publishes only after all asset uploads succeed and GitHub lists exactly one draft for the version, with every verified file and no other. It does not overwrite an existing release. Build artifacts include checksums, the source commit and verification reports. Binaries are not code-signed by this workflow.

The workflow runs on `workflow_dispatch` (and on pushes to the legacy `codex/release-0.1.2` and `codex/workspace-0.2.0` branches). Every run prepares sources and licenses, tests, builds, smoke-tests and installation-verifies both packages, and uploads `package-windows`, `package-deb`, `third-party-licenses` and `corresponding-sources` artifacts for 14 days.

The `publish` job runs only for `refs/heads/main` (and the legacy `codex/release-0.1.2` branch), after both native jobs succeed. It publishes the version declared in `pyproject.toml` with `packaging/release-notes.md` as the release text. It first creates the tag `v<version>` on the exact built commit. It never moves a tag and never replaces a published release, so each version can be published once. Only one `publish` job runs at a time, whichever branch it was started for; another one waits, and then stops if the version has been published.

If the job stops after creating the tag, for example because an upload failed or the draft was not complete, use **Re-run failed jobs** on that run, or dispatch the workflow again while `main` still points at the same commit. The job then continues only if the tag points directly at that commit and the version has not been published. It deletes the draft that the interrupted run left and uploads the current run's files again. It stops without changing anything if the tag is annotated or points at another commit, if the version has been published, or if a draft for it was not created by this workflow or has no tag. Then review the tag and the draft by hand, or release a new version.

To verify a release candidate without publishing, dispatch the workflow on another branch that points at the same commit. Its `publish` job is skipped:

```bash
gh workflow run release.yml --ref <verification-branch>   # build, test and install-verify only
gh workflow run release.yml --ref main                    # additionally publishes v<version>
```
