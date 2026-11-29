#!/usr/bin/env bash
# Run every exploit in a scratch directory that contains the samples.
set -euo pipefail
cd "$(dirname "$0")"

rm -rf run
mkdir -p run
cp samples/* exploits/*.py run/
chmod +x run/*

cd run
exec python3 verify_all.py
