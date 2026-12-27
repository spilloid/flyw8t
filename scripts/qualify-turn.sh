#!/usr/bin/env bash
# Linux, iproute2, util-linux, coturn and Python 3.10+ with aioice==0.10.1.
# Run "bash scripts/qualify-turn.sh" as a normal user. On a GitHub-hosted
# runner restricting user namespaces, use --hosted for a fresh netns via sudo.
# With --hosted /absolute/path/to/support_browser run the Flyw8t video tests.
set -euo pipefail
cd "$(dirname "$0")/.."
python=$(command -v python3)
turn=$(command -v turnserver)
case "${1:-}" in
  '') isolate=(unshare --user --map-root-user --net) ;;
  --hosted)
    [[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted && $EUID != 0 ]]
    isolate=(sudo -n unshare --net)
    ;;
  *) echo "usage: bash scripts/qualify-turn.sh [--hosted [support_browser]]" >&2; exit 2 ;;
esac
timeout --kill-after=8s 360s "${isolate[@]}" bash -se -- \
  "$(readlink /proc/self/ns/net)" "$(id -u)" "$(id -g)" "$python" "$turn" "${1:-}" "${2:-}" <<'PRIVATE'
set -euo pipefail
# Refuse to touch any existing network, even when invoked from a container.
[[ "$(readlink /proc/self/ns/net)" != "$1" && -z "$(ip -o addr show)" ]]
[[ "$(ip -o link show | wc -l)" == 1 ]]
run=()
if [[ "$6" == --hosted ]]; then
  [[ "${SUDO_UID:-}" == "$2" && "$2" != 0 ]]
  run=(setpriv --reuid="$2" --regid="$3" --clear-groups --reset-env)
fi
ip link set lo up
if [[ -n "$7" ]]; then
  [[ "$6" == --hosted && "$7" == /* && -x "$7" ]]
  # Chrome needs a non-loopback interface. This dummy has no other end.
  ip link add turntest0 type dummy
  ip addr add 192.0.2.1/24 dev turntest0
  ip link set turntest0 up
  ip route add default dev turntest0
  exec "${run[@]}" "$4" -B scripts/qualify_turn.py "$5" browser "$7"
fi
for suffix in 1 2 3; do ip address add "192.0.2.$suffix/32" dev lo; done
"${run[@]}" "$4" -B scripts/qualify_turn.py "$5" direct forced

# Keep both host candidates intact. Inside this disposable namespace only,
# block the two direct paths before local delivery. Both peers can still use
# .1 for the TURN listener and allocations. Namespace exit drops all rules.
ip rule add pref 50 lookup local
ip rule del pref 0 lookup local
ip rule add pref 20 from 192.0.2.2 to 192.0.2.3 prohibit
ip rule add pref 21 from 192.0.2.3 to 192.0.2.2 prohibit
"${run[@]}" "$4" -B scripts/qualify_turn.py "$5" automatic
PRIVATE
