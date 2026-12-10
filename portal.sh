#!/bin/sh
set -eu
cd "$(dirname "$0")"
export APEX_VAULT_MODE=portal
exec sh ./start.sh "$@"
