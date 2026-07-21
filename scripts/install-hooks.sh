#!/usr/bin/env bash
# One-time setup: point git at the versioned .githooks/ dir and make the hook executable.
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

chmod +x .githooks/pre-commit
git config core.hooksPath .githooks

echo "pre-commit hook installed (git config core.hooksPath .githooks)"
