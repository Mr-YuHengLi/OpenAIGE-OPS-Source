#!/usr/bin/env bash
set -euo pipefail
umask 077
here="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
installer="$here/install-native-system.py"
bundle="$here/OpenAIGE-OPS-1.1.6-ubuntu-24.04-amd64.zip"
installer_sha=1576946d7753b36a0771440fcd15927ab1675eedda1ee273b8e05626cf9ce701
bundle_sha=0454f311ada0f3bf3bd8d07864a2a90079a07af68fee113b9145c0ac72f911b0
usage() {
  printf '%s\n' 'Usage: ./install.sh --panel-host NAME --cert LEAF.pem --key KEY.pem --ca CA.pem' \
    '       ./install.sh --verify-only' \
    'Ubuntu 24.04 AMD64 + systemd; loopback only. This does not configure public access, DNS, or TLS issuance.'
}
verify_files() {
  [[ -f "$installer" && ! -L "$installer" && -f "$bundle" && ! -L "$bundle" ]] || {
    printf '%s\n' 'Expected regular installer and bundle files next to install.sh' >&2
    return 2
  }
  local actual_installer actual_bundle
  actual_installer=$(sha256sum < "$installer")
  actual_bundle=$(sha256sum < "$bundle")
  [[ "${actual_installer%% *}" == "$installer_sha" && "${actual_bundle%% *}" == "$bundle_sha" ]] || {
    printf '%s\n' 'Installer or package SHA-256 does not match the reviewed release.' >&2
    return 2
  }
}
if [[ $# == 1 && $1 == --help ]]; then usage; exit 0; fi
if [[ $# == 1 && $1 == --verify-only ]]; then verify_files; printf '%s\n' 'Exact installer and package SHA-256 verified.'; exit 0; fi
declare -A values=()
while (( $# )); do
  case "$1" in
    --panel-host|--cert|--key|--ca)
      flag=$1
      if (( $# < 2 )) || [[ -z $2 || $2 == --* || ${values[$flag]+x} ]]; then usage >&2; exit 2; fi
      values[$flag]=$2
      shift 2;;
    *) usage >&2; exit 2;;
  esac
done
for flag in --panel-host --cert --key --ca; do
  if [[ ! ${values[$flag]+x} ]]; then usage >&2; exit 2; fi
done
verify_files
if [[ ! -t 0 ]]; then printf '%s\n' 'Run interactively; the owner password is requested by the installer, not as a command argument.' >&2; exit 2; fi
args=(/usr/bin/python3 -I -B "$installer" install --bundle "$bundle" --sha256 "$bundle_sha"
      --panel-host "${values[--panel-host]}" --cert "${values[--cert]}" --key "${values[--key]}" --ca "${values[--ca]}")
if (( EUID == 0 )); then exec "${args[@]}"; fi
exec sudo -- "${args[@]}"
