#!/bin/bash -p
# Install a root-owned copy for sudo. Never run checkout code as sudo root.
set -eu
export PATH=/usr/bin:/bin
case "${1-}:$#" in
    start:5|stop:2) ;;
    *) echo "Expected start RUN_DIR NETWORK CIDR RUN_ID or stop PID_FILE" >&2; exit 2 ;;
esac

if (( EUID == 0 )) && [[ -n ${SUDO_UID:-} && $SUDO_UID != 0 ]]; then
    home=$(getent passwd "$SUDO_UID" | cut -d: -f6)
    [[ $home == /* && $SUDO_GID =~ ^[0-9]+$ ]]
    repo="$home/container-sec"
    caps=-all
    if [[ $1 == start ]]; then caps=-all,+net_raw; fi
    exec /usr/bin/setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --init-groups \
        --bounding-set="$caps" --inh-caps="$caps" --ambient-caps="$caps" \
        /usr/bin/env -i HOME="$home" PATH=/usr/bin:/bin \
        /usr/bin/python3 -I -S "$repo/dashboard/live_controller.py" "$@"
fi

exec /usr/bin/python3 -I -S "$(dirname "$0")/live_controller.py" "$@"
