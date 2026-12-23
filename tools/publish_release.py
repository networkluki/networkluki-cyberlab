"""Publish validated artifacts from the exact CI checkout; never replace a release."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_AUTHOR = "github-actions[bot]"


def workflow_drafts(repository: str, tag: str) -> list[dict]:
    """Return the drafts this workflow created for the tag; refuse any other release."""
    pages = json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{repository}/releases?per_page=100", "--paginate", "--slurp"],
        timeout=60, encoding="utf-8"))
    releases = [release for page in pages for release in page if release["tag_name"] == tag]
    for release in releases:
        if release["draft"] is not True or release["published_at"] is not None:
            raise RuntimeError(f"{tag} has already been published; refusing to replace it")
        if release["author"]["login"] != WORKFLOW_AUTHOR:
            raise RuntimeError(f"The existing draft for {tag} was not created by this workflow; review it by hand")
    return releases


def tag_exists(repository: str, tag: str) -> bool:
    # This endpoint matches by prefix and answers an empty list, not an error, for no match.
    refs = json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{repository}/git/matching-refs/tags/{tag}"], timeout=60, encoding="utf-8"))
    return any(ref["ref"] == f"refs/tags/{tag}" for ref in refs)


def main() -> None:
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GITHUB_REPOSITORY") != "networkluki/networkluki-cyberlab":
        raise SystemExit("Publishing is restricted to the project's GitHub Actions workflow")
    version = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Release version must contain three numeric components")
    commit = os.environ.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("A complete source commit SHA is required")
    release = ROOT / "dist" / "release"
    required = [release / f"NetworkLuki-CyberLab-{version}-Setup-x64.exe",
                release / f"networkluki-cyberlab_{version}_amd64.deb"]
    for asset in required:
        if not asset.is_file() or asset.stat().st_size < 1024:
            raise RuntimeError(f"Missing release package: {asset.name}")
    for target in ("windows", "deb"):
        report = json.loads((release / f"installation-verification-{target}.json").read_text(encoding="utf-8"))
        if report.get("ok") is not True or report.get("installer_verified") is not True or report.get("version") != version:
            raise RuntimeError(f"Missing successful installer verification for {target}")
    source_manifest = json.loads((release / "third-party-sources.json").read_text(encoding="utf-8"))
    if not source_manifest.get("sources"):
        raise RuntimeError("Corresponding dependency source manifest is empty")
    for source in source_manifest["sources"]:
        filename = source["filename"]
        if Path(filename).name != filename or not filename.endswith(".tar.xz"):
            raise RuntimeError("Invalid source archive filename")
        archive = release / filename
        with archive.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != source["sha256"]:
            raise RuntimeError(f"Corresponding source checksum mismatch: {filename}")
    (release / "SOURCE_COMMIT.txt").write_text(commit + "\n", encoding="utf-8")
    assets = sorted(p for p in release.iterdir() if p.is_file() and p.name != "SHA256SUMS")
    manifest = []
    for path in assets:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        manifest.append(f"{digest.hexdigest()}  {path.name}\n")
    checksums = release / "SHA256SUMS"
    checksums.write_text("".join(manifest), encoding="utf-8")
    assets.append(checksums)
    tag = f"v{version}"
    notes = ROOT / "packaging" / "release-notes.md"
    repository = os.environ["GITHUB_REPOSITORY"]
    # Refuse a published version before changing anything on GitHub.
    drafts = workflow_drafts(repository, tag)
    # A rerun after a failed upload finds the tag that the first attempt created.
    # The check below continues only if that tag is exactly this commit.
    if not tag_exists(repository, tag):
        if drafts:
            # An interrupted run leaves its tag as well, so this draft is not one.
            raise RuntimeError(f"A draft for {tag} exists without its tag; review it by hand")
        # Create the tag explicitly. GitHub rejects an existing ref, so an old tag
        # cannot silently point this release at a different commit.
        subprocess.run(["gh", "api", f"repos/{repository}/git/refs", "--method", "POST",
                        "--raw-field", f"ref=refs/tags/{tag}", "--raw-field", f"sha={commit}"],
                       check=True, timeout=60, stdout=subprocess.DEVNULL)
    tag_query = ["gh", "api", f"repos/{repository}/git/ref/tags/{tag}"]
    tag_state = json.loads(subprocess.check_output(tag_query, timeout=60, text=True))
    if tag_state.get("object", {}).get("sha") != commit or tag_state["object"].get("type") != "commit":
        raise RuntimeError("Release tag does not identify the exact built commit")
    # A leftover draft can hold a partial upload or another build's files, so
    # never publish it: delete it and upload this run's verified files again.
    for draft in drafts:
        print(f"Deleting unpublished draft {draft['id']} of an interrupted run", flush=True)
        subprocess.run(["gh", "api", f"repos/{repository}/releases/{draft['id']}", "--method", "DELETE"],
                       check=True, timeout=60, stdout=subprocess.DEVNULL)
    command = ["gh", "release", "create", tag, *map(str, assets), "--verify-tag",
               "--title", f"NetworkLuki CyberLab {version}", "--notes-file", str(notes), "--draft"]
    subprocess.run(command, check=True, timeout=600)
    tag_state = json.loads(subprocess.check_output(tag_query, timeout=60, text=True))
    if tag_state.get("object", {}).get("sha") != commit:
        raise RuntimeError("Release tag changed while uploading; draft retained")
    # The last command publishes the draft it finds for the tag, so there must be one, and it must be complete.
    for delay in (5, 15, 0):  # in case the listing lags behind the upload
        uploaded = [sorted(asset["name"] for asset in draft["assets"] if asset["state"] == "uploaded")
                    for draft in workflow_drafts(repository, tag)]
        if uploaded == [sorted(path.name for path in assets)]:
            break
        time.sleep(delay)
    else:
        raise RuntimeError(f"Expected one draft for {tag} with every verified file, found {uploaded}; not published")
    subprocess.run(["gh", "release", "edit", tag, "--draft=false", "--latest"], check=True, timeout=60)
    print(f"Published {tag} from {commit}", flush=True)


if __name__ == "__main__":
    main()
