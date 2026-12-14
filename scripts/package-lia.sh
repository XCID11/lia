#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source_pi="$root/pi"
node_version=v24.22.3

case $(uname -s) in
    Linux) platform=linux ;;
    Darwin) platform=darwin ;;
    *) printf 'The LIA ZIP builder supports Linux and macOS.\n' >&2; exit 1 ;;
esac
case $(uname -m) in
    x86_64) architecture=x64 ;;
    aarch64|arm64) architecture=arm64 ;;
    *) printf 'The LIA ZIP builder supports x64 and arm64.\n' >&2; exit 1 ;;
esac

if (( $# > 1 )); then
    printf 'Usage: %s [--prepare | archive.zip]\n' "$0" >&2
    exit 1
fi

staging=$(mktemp -d "${TMPDIR:-/tmp}/lia-package.XXXXXXXX")
# npm compares the prefix with its physical path. A symlinked TMPDIR
# (such as /var on macOS) can make it treat the package as a missing link.
staging=$(cd -- "$staging" && pwd -P)
trap 'rm -rf -- "$staging"' EXIT

archive="node-$node_version-$platform-$architecture.tar.xz"
cache=${LIA_PACKAGE_CACHE:-"$root/target/lia-package-cache"}
mkdir -p -- "$cache"
cache=$(cd -- "$cache" && pwd)
download="$cache/$archive"

check_archive() {
    local expected actual
    expected=$(awk -v name="$archive" '$2 == name { print $1 }' "$source_pi/node-shasums.txt")
    [[ $expected =~ ^[0-9a-f]{64}$ ]] || return 1
    if command -v sha256sum >/dev/null; then
        actual=$(sha256sum "$1")
    else
        actual=$(shasum -a 256 "$1")
    fi
    [[ ${actual%% *} == "$expected" ]]
}

if [[ ! -f $download ]] || ! check_archive "$download"; then
    curl --fail --silent --show-error --location --retry 2 \
        "https://nodejs.org/dist/$node_version/$archive" \
        --output "$staging/$archive"
    if ! check_archive "$staging/$archive"; then
        printf 'Node.js archive did not match the pinned checksum.\n' >&2
        exit 1
    fi
    mv -- "$staging/$archive" "$download"
fi

# Use npm from the same verified Node.js archive to install the exact lockfile.
mkdir -p -- "$staging/node"
tar -xJf "$download" --strip-components=1 -C "$staging/node"
node="$staging/node/bin/node"
npm="$staging/node/lib/node_modules/npm/bin/npm-cli.js"
expected_pi=$(
    "$node" -p 'require(process.argv[1]).dependencies["@earendil-works/pi-coding-agent"]' \
        "$source_pi/package.json"
)

install_pi() {
    local app_pi=$1
    mkdir -p -- "$app_pi/node/bin"
    install -m 0755 -- "$node" "$app_pi/node/bin/node"
    install -m 0644 -- "$staging/node/LICENSE" "$app_pi/node/LICENSE"
    touch "$staging/npm-user" "$staging/npm-global"
    "$node" "$npm" ci --prefix "$app_pi" --cache "$cache/npm" \
        --userconfig "$staging/npm-user" --globalconfig "$staging/npm-global" \
        --omit=dev --ignore-scripts --no-bin-links --no-audit --no-fund --no-update-notifier >&2
    local actual_pi
    actual_pi=$(PI_CODING_AGENT_DIR="$staging/version-profile" "$app_pi/node/bin/node" \
        "$app_pi/node_modules/@earendil-works/pi-coding-agent/dist/bundle/cli.js" --offline --version)
    if [[ $actual_pi != "$expected_pi" ]]; then
        printf 'Expected Pi %s but found %s.\n' "$expected_pi" "$actual_pi" >&2
        exit 1
    fi
}

if [[ ${1-} == --prepare ]]; then
    install_pi "$source_pi"
    printf '%s\n' "$source_pi"
    exit
fi

version=$(sed -n 's/^version = "\([^"]*\)"$/\1/p' "$root/Cargo.toml")
release="lia-$version-$platform-$architecture"
output=${1:-"$root/target/$release.zip"}
mkdir -p -- "$(dirname -- "$output")"
output=$(cd -- "$(dirname -- "$output")" && pwd)/$(basename -- "$output")
if [[ -e $output || -L $output ]]; then
    printf 'Archive already exists: %s\n' "$output" >&2
    exit 1
fi

binary=${LIA_PACKAGE_BINARY:-"$root/${CARGO_TARGET_DIR:-target}/release/lia"}
if [[ -z ${LIA_PACKAGE_BINARY-} ]]; then
    (cd -- "$root" && cargo build --locked --release) >&2
    if [[ ${CARGO_TARGET_DIR-} = /* ]]; then
        binary="$CARGO_TARGET_DIR/release/lia"
    fi
fi
app="$staging/$release"
app_pi="$app/pi"
mkdir -p -- "$app_pi"
mkdir -m 0700 -- "$app/config"
mkdir -- "$app/config/skills" "$app/config/prompts"
install -m 0755 -- "$binary" "$app/lia"
install -m 0644 -- "$root/LICENSE" "$root/README.md" "$app/"
install -m 0644 -- "$source_pi/package.json" "$source_pi/package-lock.json" "$source_pi/PI.LICENSE" "$app_pi/"
cp -R -- "$source_pi/extension" "$root/skills" "$root/prompts" "$app_pi/"
install_pi "$app_pi"
python3 "$root/scripts/package-assets.py" "$app"
(cd -- "$staging" && zip -q -r "$staging/$release.zip" "$release")
mv -- "$staging/$release.zip" "$output"
printf '%s\n' "$output"
