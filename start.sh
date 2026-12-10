#!/bin/sh
# Trusted desktop only. Review requirements.txt and constraints.txt before installing.
set -eu
umask 077
cd "$(dirname "$0")"
if [ ! -x .venv/bin/python ]; then
    if ! command -v python3.12 >/dev/null 2>&1; then
        printf '%s\n' "Install CPython 3.12 and ensure python3.12 is on your PATH." >&2
        exit 1
    fi
    python3.12 -m venv .venv
fi
if [ ! -f .venv/.vault-ready ] || [ requirements.txt -nt .venv/.vault-ready ] || [ constraints.txt -nt .venv/.vault-ready ]; then
    .venv/bin/python -m pip install --disable-pip-version-check --only-binary=:all: -r requirements.txt
    .venv/bin/python -m pip check
    .venv/bin/python -c 'from vault import he, local, server'
    touch .venv/.vault-ready
fi
case "${APEX_VAULT_MODE:-start}" in
    portal) exec .venv/bin/python -m vault portal "$@" ;;
    start) exec .venv/bin/python -m vault start "$@" ;;
    *) echo "Unknown launch mode." >&2; exit 1 ;;
esac
