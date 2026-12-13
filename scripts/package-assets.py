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
    # Keep the sample and screenshots out of the ZIP. Link to this build's revision.
    readme = app / "README.md"
    revision = os.environ.get("GITHUB_SHA", "main").encode()
    readme.write_bytes(
        readme.read_bytes()
        .replace(b"](samples/images/", b"](https://raw.githubusercontent.com/sumeshi/lia/" + revision + b"/samples/images/")
        .replace(b"](samples/", b"](https://github.com/sumeshi/lia/blob/" + revision + b"/samples/")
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
