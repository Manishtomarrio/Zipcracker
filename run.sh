#!/usr/bin/env bash
# Start the ZipCrack dashboard.
set -euo pipefail
cd "$(dirname "$0")"
exec python3 app.py "$@""
