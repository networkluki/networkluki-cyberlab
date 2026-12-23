from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
VERSION = "9.8.7"
TAG = f"v{VERSION}"
COMMIT = "c" * 40
OTHER_COMMIT = "d" * 40
BOT = "github-actions[bot]"
START_PROCESS = subprocess.Popen

# A stand-in for the gh executable, run as a real process. It keeps the tags and
# releases in a JSON file and answers only the calls publishing is expected to make.
FAKE_GH = r'''
import json, os, sys
from pathlib import Path

path = Path(os.environ["FAKE_GH_STATE"])
state = json.loads(path.read_text(encoding="utf-8"))
arguments = sys.argv[1:]
repository = "repos/networkluki/networkluki-cyberlab/"


def finish(payload=None, error=None):
    path.write_text(json.dumps(state), encoding="utf-8")
    if payload is not None:
        print(json.dumps(payload))
    if error:
        print("gh: " + error, file=sys.stderr)
    raise SystemExit(1 if error else 0)


def releases(tag):
    return [item for item in state["releases"] if item["tag_name"] == tag]


if arguments[0] == "api" and arguments[1].startswith(repository):
    endpoint, options = arguments[1].removeprefix(repository), arguments[2:]
    method = options[options.index("--method") + 1] if "--method" in options else "GET"
    if method == "POST" and endpoint == "git/refs":
        fields = dict(option.split("=", 1) for option in options if "=" in option)
        if fields["ref"] in state["refs"]:
            finish(error="Reference already exists (HTTP 422)")
        state["refs"][fields["ref"]] = {"type": "commit", "sha": fields["sha"]}
        finish({})
    if method == "GET" and endpoint.startswith("git/ref/"):
        name = "refs/" + endpoint.removeprefix("git/ref/")
        if name not in state["refs"]:
            finish({"message": "Not Found"}, "Not Found (HTTP 404)")
        finish({"ref": name, "object": state["refs"][name]})
    if method == "GET" and endpoint.startswith("git/matching-refs/"):
        prefix = "refs/" + endpoint.removeprefix("git/matching-refs/")
        finish([{"ref": name, "object": target} for name, target in sorted(state["refs"].items())
                if name.startswith(prefix)])
    if method == "GET" and endpoint == "releases?per_page=100" and options == ["--paginate", "--slurp"]:
        if state["listing_fails"]:
            finish(error="Service Unavailable (HTTP 503)")
        listing = [{**item, "assets": [{"name": name, "state": "uploaded"} for name in item["assets"]]}
                   for item in state["releases"]]
        for item in listing:
            for asset in list(item["assets"]):
                if state["listing_lacks"][:1] == [asset["name"]]:  # one entry for each answer that lacks an asset
                    state["listing_lacks"].pop(0)
                    item["assets"].remove(asset)
                    break
                if asset["name"] == state["incomplete_asset"]:
                    asset["state"] = "starter"
        finish([[item] for item in listing])
    if method == "DELETE" and endpoint.startswith("releases/"):
        remaining = [item for item in state["releases"] if str(item["id"]) != endpoint.split("/")[1]]
        if len(remaining) == len(state["releases"]):
            finish(error="Not Found (HTTP 404)")
        state["releases"] = remaining
        finish()
if arguments[:2] == ["release", "create"] and {"--verify-tag", "--draft"} <= set(arguments):
    tag = arguments[2]
    files = [Path(item) for item in arguments[3:arguments.index("--verify-tag")]]
    if "refs/tags/" + tag not in state["refs"]:
        finish(error="tag does not exist")
    failure, state["upload_failure"] = state["upload_failure"], None
    if failure != "before the draft":
        kept = files[:1] if failure else files
        state["next_id"] += 1
        state["releases"].append({
            "id": state["next_id"], "tag_name": tag, "draft": True, "published_at": None,
            "author": {"login": "github-actions[bot]"},
            "assets": {item.name: item.read_bytes().hex() for item in kept}})
    finish(error="HTTP 502: Bad Gateway (uploads.github.com)" if failure else None)
if arguments[:2] == ["release", "edit"] and arguments[3:] == ["--draft=false", "--latest"]:
    # With several drafts for one tag, the one that gets published is not defined.
    release = releases(arguments[2])[0]
    release.update(draft=False, published_at="2026-01-01T00:00:00Z")
    finish()
finish(error="unexpected call: " + " ".join(arguments))
'''


def load_tool(name: str):
    spec = importlib.util.spec_from_file_location(f"cyberlab_{name}", ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PublishReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.release = self.root / "dist" / "release"
        self.release.mkdir(parents=True)
        (self.root / "packaging").mkdir()
        (self.root / "packaging" / "release-notes.md").write_text("Notes\n", encoding="utf-8")
        (self.root / "pyproject.toml").write_text(f'[project]\nversion = "{VERSION}"\n', encoding="utf-8")
        (self.release / f"NetworkLuki-CyberLab-{VERSION}-Setup-x64.exe").write_bytes(b"A" * 1024)
        (self.release / f"networkluki-cyberlab_{VERSION}_amd64.deb").write_bytes(b"B" * 1024)
        for target in ("windows", "deb"):
            (self.release / f"installation-verification-{target}.json").write_text(
                json.dumps({"ok": True, "installer_verified": True, "version": VERSION}), encoding="utf-8")
        (self.release / "source.tar.xz").write_bytes(b"source")
        (self.release / "third-party-sources.json").write_text(json.dumps({"sources": [
            {"filename": "source.tar.xz", "sha256": hashlib.sha256(b"source").hexdigest()}]}), encoding="utf-8")
        self.gh = self.root / "fake_gh.py"
        self.gh.write_text(FAKE_GH, encoding="utf-8")
        self.state_path = self.root / "gh-state.json"
        # The neighbouring version shares the tag's prefix and must never matter.
        self.write_state({
            "refs": {f"refs/tags/{TAG}0": {"type": "commit", "sha": OTHER_COMMIT}},
            "releases": [self.published(1, f"{TAG}0")],
            "next_id": 100, "upload_failure": None, "listing_fails": False, "listing_lacks": [],
            "incomplete_asset": None})

    @staticmethod
    def draft(identifier: int, tag: str = TAG, *, author: str = BOT, published_at: str | None = None) -> dict:
        return {"id": identifier, "tag_name": tag, "draft": True, "published_at": published_at,
                "author": {"login": author}, "assets": {"stale.bin": "00"}}

    @classmethod
    def published(cls, identifier: int, tag: str = TAG) -> dict:
        return {**cls.draft(identifier, tag, published_at="2025-01-01T00:00:00Z"), "draft": False}

    def read_state(self) -> dict:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def write_state(self, state: dict) -> None:
        self.state_path.write_text(json.dumps(state), encoding="utf-8")

    def prepare(self, *releases: dict, sha: str | None = COMMIT, kind: str = "commit", **changes) -> dict:
        state = self.read_state()
        if sha is not None:
            state["refs"][f"refs/tags/{TAG}"] = {"type": kind, "sha": sha}
        state["releases"].extend(releases)
        state.update(changes)
        self.write_state(state)
        return state

    def publish(self, before_call=lambda arguments: None) -> None:
        def popen(arguments, *args, **kwargs):
            self.assertEqual(arguments[0], "gh")
            before_call(arguments[1:])
            kwargs.setdefault("stderr", subprocess.DEVNULL)
            return START_PROCESS([sys.executable, "-I", str(self.gh), *arguments[1:]], *args, **kwargs)

        environment = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "networkluki/networkluki-cyberlab",
                       "GITHUB_SHA": COMMIT, "FAKE_GH_STATE": str(self.state_path)}
        module = load_tool("publish_release")
        with mock.patch.object(module, "ROOT", self.root), mock.patch.dict(os.environ, environment), \
                mock.patch.object(module, "time", create=True), \
                mock.patch.object(subprocess, "Popen", popen), contextlib.redirect_stdout(io.StringIO()):
            module.main()

    def assert_published_once(self) -> None:
        state = self.read_state()
        self.assertEqual(state["refs"][f"refs/tags/{TAG}"], {"type": "commit", "sha": COMMIT})
        releases = [item for item in state["releases"] if item["tag_name"] == TAG]
        self.assertEqual(len(releases), 1)
        self.assertIs(releases[0]["draft"], False)
        self.assertEqual(releases[0]["assets"],
                         {path.name: path.read_bytes().hex() for path in self.release.iterdir()})
        self.assertIn("SHA256SUMS", releases[0]["assets"])
        self.assertIn(self.published(1, f"{TAG}0"), state["releases"])

    def assert_refused(self, state: dict) -> None:
        with self.assertRaises((RuntimeError, subprocess.CalledProcessError)):
            self.publish()
        self.assertEqual(self.read_state(), state)

    def test_first_publication_creates_the_tag_and_one_release(self):
        self.publish()
        self.assert_published_once()

    def test_rerun_continues_with_the_tag_of_the_same_commit(self):
        self.prepare()
        self.publish()
        self.assert_published_once()

    def test_rerun_replaces_the_drafts_of_interrupted_runs(self):
        self.prepare(self.draft(5), self.draft(6))
        self.publish()
        self.assert_published_once()

    def test_failed_upload_can_be_rerun(self):
        initial = self.read_state()
        for failure in ("before the draft", "during the upload"):
            with self.subTest(failure=failure):
                self.write_state({**initial, "upload_failure": failure})
                with self.assertRaises(subprocess.CalledProcessError):
                    self.publish()
                interrupted = [item for item in self.read_state()["releases"] if item["tag_name"] == TAG]
                self.assertEqual([item["draft"] for item in interrupted],
                                 [] if failure == "before the draft" else [True])
                self.publish()
                self.assert_published_once()

    def test_draft_without_every_verified_file_is_not_published(self):
        initial = self.read_state()
        for name, changes in (("missing", {"listing_lacks": ["SHA256SUMS"] * 9}),
                              ("not completely uploaded", {"incomplete_asset": "source.tar.xz"})):
            with self.subTest(name):
                self.write_state({**initial, **changes})
                with self.assertRaisesRegex(RuntimeError, "with every verified file, found .*; not published"):
                    self.publish()
                draft = self.read_state()["releases"][-1]
                self.assertEqual((draft["tag_name"], draft["draft"]), (TAG, True))
        self.write_state({**self.read_state(), "incomplete_asset": None})
        self.publish()  # a rerun, as after a failed upload
        self.assert_published_once()

    def test_listing_that_lags_behind_the_upload_is_read_again(self):
        self.prepare(sha=None, listing_lacks=["SHA256SUMS"])
        self.publish()
        self.assertEqual(self.read_state()["listing_lacks"], [])
        self.assert_published_once()

    def test_draft_of_another_run_is_not_published(self):
        def another_run(arguments: list[str]) -> None:
            state = self.read_state()
            if arguments[1].endswith(f"/git/ref/tags/{TAG}") and state["releases"][-1]["tag_name"] == TAG \
                    and state["next_id"] == 101:  # the first run has just uploaded its files
                self.write_state({**state, **changes})
                with contextlib.suppress(subprocess.CalledProcessError):
                    self.publish()

        initial = self.read_state()
        # The other run deletes the complete draft; its own upload stops before or after it has created one.
        for failure in ("before the draft", "during the upload"):
            with self.subTest(failure=failure):
                self.write_state(initial)
                changes = {"upload_failure": failure}
                with self.assertRaisesRegex(RuntimeError, "not published"):
                    self.publish(another_run)
                self.assertTrue(all(item["draft"] for item in self.read_state()["releases"] if item["tag_name"] == TAG))
                self.publish()
                self.assert_published_once()

    def test_second_draft_for_the_tag_stops_publishing(self):
        def add_draft(arguments: list[str]) -> None:
            if arguments[:2] == ["release", "create"]:
                self.prepare(self.draft(5))

        with self.assertRaisesRegex(RuntimeError, "Expected one draft .*stale.bin.*; not published"):
            self.publish(add_draft)
        self.assertTrue(all(item["draft"] for item in self.read_state()["releases"] if item["tag_name"] == TAG))

    def test_published_release_is_never_replaced(self):
        initial = self.read_state()
        published = self.published(5)
        for name, releases in (("alone", [published]), ("next to a draft", [self.draft(6), published]),
                               ("without a date", [{**published, "published_at": None}])):
            with self.subTest(name):
                self.write_state(initial)
                self.assert_refused(self.prepare(*releases))

    def test_tag_on_another_commit_is_refused(self):
        self.assert_refused(self.prepare(sha=OTHER_COMMIT))
        self.assert_refused(self.prepare(self.draft(5), sha=OTHER_COMMIT))

    def test_annotated_tag_is_refused(self):
        self.assert_refused(self.prepare(sha=OTHER_COMMIT, kind="tag"))
        self.assert_refused(self.prepare(sha=COMMIT, kind="tag"))

    def test_drafts_this_workflow_did_not_leave_are_kept(self):
        initial = self.read_state()
        for name, release, sha in (("written by a person", self.draft(5, author="someone"), COMMIT),
                                   ("published before", self.draft(5, published_at="2025-01-01T00:00:00Z"), COMMIT),
                                   ("without a tag", self.draft(5), None)):
            with self.subTest(name):
                self.write_state(initial)
                self.assert_refused(self.prepare(release, sha=sha))

    def test_unreadable_release_list_stops_a_rerun(self):
        self.assert_refused(self.prepare(self.draft(5), listing_fails=True))


class ReleaseWorkflowTests(unittest.TestCase):
    def test_publish_jobs_do_not_overlap_and_run_only_for_the_release_branches(self):
        text = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        publish = job("release.yml", "publish")
        # Runs for different branches can overlap, so the group must not depend on the branch.
        self.assertIn("\n    concurrency:\n      group: cyberlab-publish\n      cancel-in-progress: false\n", publish)
        self.assertEqual(re.findall(r"^ *group: (.+)$", text, re.MULTILINE),
                         ["cyberlab-release-${{ github.ref }}", "cyberlab-publish"])
        self.assertIn("\n    needs: [sources, windows, debian]\n"
                      "    if: github.ref == 'refs/heads/codex/release-0.1.2' || github.ref == 'refs/heads/main'\n", publish)
        self.assertEqual(text.count("contents: write"), 1)


class BuildToolTests(unittest.TestCase):
    def test_debian_package_depends_on_the_ca_store(self):
        module = load_tool("build_release")
        self.assertIn("ca-certificates", module.LINUX_DEPENDS)
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            bundle = work / "bundle"
            bundle.mkdir()
            (bundle / module.APP).write_bytes(b"binary")
            with mock.patch.object(module.shutil, "which", return_value="dpkg-deb"), \
                    mock.patch.object(module.platform, "libc_ver", return_value=("glibc", "2.41")), \
                    mock.patch.object(module, "run"), mock.patch.object(module, "smoke_test"):
                try:
                    module.build_deb(bundle, work, work, VERSION, [{"library": "libz.so.1", "packages": ["zlib1g"]}])
                except OSError as error:
                    if os.name == "nt":
                        self.skipTest(f"Symlink creation unavailable: {error}")
                    raise
            control = (work / "deb-root" / "DEBIAN" / "control").read_text(encoding="utf-8")
        depends = re.search(r"^Depends: (.+)$", control, re.MULTILINE)[1].split(", ")
        self.assertIn("ca-certificates", depends)
        self.assertIn("libc6 (>= 2.41)", depends)
        self.assertIn("zlib1g", depends)

    def test_source_download_identifies_the_current_version(self):
        module = load_tool("prepare_sources")
        requests = []

        class Response(io.BytesIO):
            status = 200
            headers = {}

        class Opener:
            def open(self, request, timeout):
                requests.append(request)
                response = Response(b"archive")
                response.url = request.full_url
                return response

        source = {**module.source_manifest()[0], "sha256": hashlib.sha256(b"archive").hexdigest()}
        with tempfile.TemporaryDirectory() as temporary, \
                mock.patch.object(module.urllib.request, "build_opener", return_value=Opener()):
            module.download_source(source, Path(temporary))
        version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        self.assertEqual([request.get_header("User-agent") for request in requests],
                         [f"NetworkLuki-CyberLab-source-packaging/{version}"])


def locked_requirements(name: str) -> dict[str, str]:
    """Return package versions; reject any line that is not an exact, hashed pin."""
    text = (ROOT / "packaging" / name).read_text(encoding="utf-8").replace("\\\n", " ")
    lines = [line.strip() for line in text.splitlines()]
    lines = [line for line in lines if line and not line.startswith("#")]
    if lines.pop(0) != "--only-binary :all:":
        raise AssertionError(f"{name} must exclude source distributions")
    versions = {}
    for line in lines:
        match = re.fullmatch(r"([a-z0-9-]+)==([0-9][0-9.]*)((?:\s+--hash=sha256:[0-9a-f]{64})+)", line)
        if match is None:
            raise AssertionError(f"{name} contains an unpinned or unhashed requirement: {line}")
        versions[match[1]] = match[2]
    return versions


def job(workflow: str, name: str) -> str:
    text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
    return re.search(rf"^  {name}:\n(?:(?:    .*)?\n)+", text, re.MULTILINE)[0]


class LockedBuildDependencyTests(unittest.TestCase):
    def test_locks_cover_the_pinned_build_inputs(self):
        build = load_tool("build_release")
        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        windows = locked_requirements("requirements-windows.txt")
        debian = locked_requirements("requirements-debian.txt")
        # PyInstaller needs these two on Windows only; every other version is shared.
        self.assertEqual(windows.keys() - debian.keys(), {"pefile", "pywin32-ctypes"})
        self.assertEqual({name: windows.get(name) for name in debian}, debian)
        self.assertEqual(debian["pyinstaller"], build.EXPECTED_PYINSTALLER)
        self.assertEqual(debian["pyside6-essentials"], build.EXPECTED_QT)
        self.assertEqual(debian["shiboken6"], build.EXPECTED_QT)
        inputs = (ROOT / "packaging" / "build-requirements.in").read_text(encoding="utf-8").splitlines()
        inputs = [line for line in inputs if line and not line.startswith("#")]
        self.assertEqual({re.split("[=>]=", line)[0] for line in inputs},
                         {"pyinstaller", "pyinstaller-hooks-contrib", "setuptools"})
        for requirement in inputs + project["project"]["dependencies"] + project["build-system"]["requires"]:
            name, operator, version = re.fullmatch(r"([A-Za-z0-9-]+)([=>]=)([0-9.]+)", requirement).groups()
            locked = debian[name.lower()]
            if operator == "==":
                self.assertEqual(locked, version)
            else:
                self.assertGreaterEqual([int(part) for part in locked.split(".")],
                                        [int(part) for part in version.split(".")])

    def test_workflows_install_only_locked_packages(self):
        project_install = "-m pip install --no-index --no-deps --no-build-isolation ."
        for workflow in ("release.yml", "tests.yml"):
            text = (WORKFLOWS / workflow).read_text(encoding="utf-8")
            self.assertEqual(len(re.findall(r"\bpip3? (?:install|download|wheel)\b", text)), 4, workflow)
            for target in ("windows", "debian"):
                with self.subTest(workflow=workflow, target=target):
                    # One command per step: a multi-line Windows step reports only its last exit code.
                    installs = re.findall(r"^        run: \S+ (-m pip .+)$", job(workflow, target), re.MULTILINE)
                    self.assertEqual(installs, [
                        f"-m pip install --require-hashes -r packaging/requirements-{target}.txt", project_install])


class TestWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = (WORKFLOWS / "tests.yml").read_text(encoding="utf-8")
        self.release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")

    def test_runs_the_suite_for_pull_requests_and_main(self):
        self.assertIn("\non:\n  pull_request:\n  push:\n    branches: [main]\n\n", self.text)
        for target, runner in (("windows", "windows-2025"), ("debian", "ubuntu-24.04")):
            with self.subTest(target):
                block = job("tests.yml", target)
                self.assertIn(f"    runs-on: {runner}\n", block)
                self.assertRegex(block, r"\n    timeout-minutes: [0-9]+\n")
                self.assertRegex(block, r"\n        run: \S+ -m unittest discover -s tests -v\n")
        self.assertIn("    container: debian:13-slim\n", job("tests.yml", "debian"))

    def test_environment_matches_the_release_build(self):
        def shared(text: str) -> list[str]:
            return re.findall(r"^ +(?:apt-get install .+|python-version: '3\.14.+|container: .+)$", text, re.MULTILINE)

        self.assertEqual(len(shared(self.text)), 3)
        self.assertEqual(shared(self.text), shared(self.release))

    def test_has_no_write_access_secrets_or_path_to_publishing(self):
        code = "\n".join(line for line in self.text.splitlines() if not line.lstrip().startswith("#"))
        self.assertEqual(re.findall(r"permissions:\n((?:  .+\n)+)", code), ["  contents: read\n"])
        self.assertNotRegex(code, r"secrets|github\.token|GH_TOKEN|write|publish|artifact|"
                                  r"pull_request_target|workflow_run|workflow_call|\n    uses:")
        # A pull request must not start the workflow that publishes, either.
        self.assertNotIn("pull_request", self.release)

    def test_uses_the_pinned_actions_of_the_release(self):
        pins = re.findall(r"uses: (\S+@[0-9a-f]{40} # v\S+)", self.text)
        self.assertEqual(len(pins), self.text.count("uses:"))
        self.assertLessEqual(set(pins), set(re.findall(r"uses: (\S+@[0-9a-f]{40} # v\S+)", self.release)))
        self.assertEqual(self.text.count("actions/checkout@"), self.text.count("persist-credentials: false"))


if __name__ == "__main__":
    unittest.main()
