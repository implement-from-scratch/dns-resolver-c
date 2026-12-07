#!/bin/sh
# Integration tests: run resolve against a fake DNS hierarchy on loopback
# addresses (no network needed).
# Usage: tests/integration.sh ./resolve [wrapper...]
set -u
APP=$1
shift
case "$APP" in
    /*) ;;
    *) APP="$(pwd)/$APP" ;;
esac
HERE=$(cd "$(dirname "$0")" && pwd)
exec python3 "$HERE/integration.py" "$APP" "$@"
