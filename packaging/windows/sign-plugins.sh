#!/usr/bin/env bash
# Sign the Windows plugins of a release: writes <dir>/<arch>/plugins/<name>.manifest.{json,sig}.
#   packaging/windows/sign-plugins.sh KEY DIR [QHCTL]
# DIR holds x64/ and x86/ with the programs built by CI. The key never leaves this computer.
# Co-authored by Mariano Mancini (Qhawaq) and Claude (Anthropic).
set -euo pipefail
[[ $# -ge 2 ]] || { sed -n '2,4p' "$0"; exit 64; }
KEY=$1; DIR=$2; QHCTL=${3:-qhctl}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
for arch in x64 x86; do
  [[ -f "$DIR/$arch/qhagent.exe" ]] || { echo "missing $DIR/$arch/qhagent.exe"; exit 1; }
  mkdir -p "$DIR/$arch/plugins"
  for n in inventory-software inventory-hardware patch-os patch-os-apply pkg; do
    [[ -f "$DIR/$arch/qh-plugin-$n.exe" ]] && mv "$DIR/$arch/qh-plugin-$n.exe" "$DIR/$arch/plugins/"
    "$QHCTL" sign-plugin --key "$KEY" --manifest "$ROOT/plugins/qh-plugin-$n/packaging/$n.manifest.template.json" \
      --binary "windows=$DIR/$arch/plugins/qh-plugin-$n.exe" --dir "$DIR/$arch/plugins"
  done
done
