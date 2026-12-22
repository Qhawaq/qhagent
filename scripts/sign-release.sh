#!/usr/bin/env bash
# Sign the plugins of a draft release on this computer, then let GitHub build the installer.
#   scripts/sign-release.sh v0.1.0 ~/qh-keys/plugins.key [QHCTL]
# Needs: gh (logged in), zip, unzip, qhctl. The key is only read here, never uploaded.
# Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).
set -euo pipefail
[[ $# -ge 2 ]] || { sed -n '2,4p' "$0"; exit 64; }
TAG=$1; KEY=$(realpath "$2"); QHCTL=${3:-qhctl}
cd "$(dirname "$0")/.."
[[ "$(git rev-parse HEAD)" == "$(git rev-parse "$TAG^{commit}")" ]] || { echo "this folder is not at $TAG: git fetch --tags && git checkout $TAG"; exit 1; }
"$QHCTL" --version
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
gh release download "$TAG" -D "$W" -p 'windows-*.zip' -p BUILD-SHA256SUMS
(cd "$W" && sha256sum -c BUILD-SHA256SUMS && unzip -q windows-x64.zip && unzip -q windows-x86.zip)
packaging/windows/sign-plugins.sh "$KEY" "$W" "$QHCTL"
(cd "$W" && zip -q plugin-manifests.zip x64/plugins/*.manifest.* x86/plugins/*.manifest.*)
gh release upload "$TAG" "$W/plugin-manifests.zip" --clobber
gh workflow run setup.yml -f tag="$TAG"
echo "signed: GitHub is building the installer (gh run watch). Then check the draft release and publish it."
