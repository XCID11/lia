"""Finish a staged portable ZIP on either platform. Requires Python 3.10+."""

from collections import defaultdict
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
PI = Path("@earendil-works/pi-coding-agent")
NOTICE_NAMES = ("license", "licence", "copying", "copyright", "notice")

# These Darwin crates omit the workspace license from their registry tarballs.
# Each listed revision of https://github.com/madsmtm/objc2 has the identical
# LICENSE.md archived under scripts/notices. Recheck on dependency upgrades.
OBJC2_NOTICES = {
    "objc2 0.6.5": "d7d2fa23ceaa5e6096c923b081040e5d81b3b9df",
    "objc2-encode 4.1.0": "8d214f5477365ffcbcbb7de058c86ed9a518efb7",
    "block2 0.6.2": "b4167b582b2f75f9a1be75495c41b765344fd03c",
    "dispatch2 0.3.1": "8852b424193ca41602281b3d7540d7c8ed51e49a",
}


def command(*args):
    return subprocess.check_output(args, cwd=ROOT, encoding="utf-8").strip()


def dependencies(target):
    metadata = json.loads(command("cargo", "metadata", "--locked", "--format-version=1",
                                  "--filter-platform", target))
    graph = metadata["resolve"]
    nodes = {node["id"]: node for node in graph["nodes"]}
    # Follow normal dependencies only. Build scripts and tests aren't shipped.
    selected = set()
    pending = [graph["root"]]
    while pending:
        package = pending.pop()
        if package in selected:
            continue
        selected.add(package)
        for dep in nodes[package]["deps"]:
            if any(kind["kind"] is None for kind in dep["dep_kinds"]):
                pending.append(dep["pkg"])
    selected.remove(graph["root"])
    return [pkg for pkg in metadata["packages"] if pkg["id"] in selected]


def write_notices(destination, target):
    packages = dependencies(target)
    documents = defaultdict(list)
    for pkg in sorted(packages, key=lambda p: (p["name"], p["version"])):
        root = Path(pkg["manifest_path"]).parent
        # duckdb-rs ships the shared repository license in its companion crate.
        if pkg["name"] == "duckdb" and not (root / "LICENSE").exists():
            companion = next(p for p in packages if p["name"] == "libduckdb-sys"
                             and p["version"] == pkg["version"] and p["repository"] == pkg["repository"])
            root = Path(companion["manifest_path"]).parent
        paths = sorted(p for p in root.rglob("*") if p.name.lower().startswith(NOTICE_NAMES) and p.is_file())
        if pkg["license_file"]:
            paths.append(root / pkg["license_file"])
        label = f"{pkg['name']} {pkg['version']}"
        if not paths and label in OBJC2_NOTICES:
            license_file = ROOT / "scripts/notices/objc2-LICENSE.md"
            text = license_file.read_text(encoding="utf-8").strip()
            if "Permission is hereby granted" not in text or "MIT" not in pkg["license"].split():
                raise RuntimeError(f"Review MIT notice for {label}.")
            documents[text].append(f"{label} / {pkg['repository']}/blob/{OBJC2_NOTICES[label]}/LICENSE.md")
            continue
        if not paths:
            raise RuntimeError(f"No license files found for {label}. Review redistribution before packaging.")
        for path in dict.fromkeys(paths):
            text = path.read_text(encoding="utf-8-sig").strip()
            if not text:
                raise RuntimeError(f"Empty notice for {label} in {path.name}")
            documents[text].append(f"{label} / {path.relative_to(root).as_posix()}")

    destination.mkdir()
    with (destination / "rust-dependencies.txt").open("w", encoding="utf-8", newline="\n") as output:
        output.write(f"LIA dependency licenses and notices ({target})\n")
        for text, sources in documents.items():
            output.write("\n" + "=" * 72 + "\n" + "\n".join(sources) + "\n\n" + text + "\n")
    rust_docs = Path(command("rustc", "--print", "sysroot")) / "share/doc/rust"
    shutil.copyfile(rust_docs / "COPYRIGHT-library.html", destination / "rust-library.html")


def prepare(app, target):
    modules = app / "pi/node_modules"
    if app == ROOT or modules.is_symlink() or not (modules / PI / "dist/bundle/cli.js").is_file():
        raise RuntimeError("Expected a staged LIA package with a bundled Pi runtime.")
    write_notices(app / "licenses", target)
    shutil.copyfile(ROOT / "scripts/review-local.py", app / "review-local.py")
    # Keep the sample and screenshots out of the ZIP. Link to this build's revision.
    readme = app / "README.md"
    revision = os.environ.get("GITHUB_SHA", "main").encode()
    repo = os.environ.get("GITHUB_REPOSITORY", "XCID11/lia").encode()
    readme.write_bytes(
        readme.read_bytes()
        .replace(b"](samples/images/", b"](https://raw.githubusercontent.com/" + repo + b"/" + revision + b"/samples/images/")
        .replace(b"](samples/", b"](https://github.com/" + repo + b"/blob/" + revision + b"/samples/")
    )

    # Keep runtime code, schemas, assets and all license files in node_modules.
    for name in ("docs", "examples"):
        directory = modules / PI / name
        if directory.is_dir():
            shutil.rmtree(directory)
    for path in modules.rglob("*"):
        if path.name.endswith((".map", ".d.ts", ".d.mts", ".d.cts")) and path.is_file():
            path.unlink()


if __name__ == "__main__":
    host = next(line.removeprefix("host: ") for line in command("rustc", "-vV").splitlines()
                if line.startswith("host: "))
    prepare(Path(sys.argv[1]).resolve(strict=True), sys.argv[2] if len(sys.argv) > 2 else host)
