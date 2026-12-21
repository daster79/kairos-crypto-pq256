#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Kairos Rails Cryptography Contributors
#
# Dry-run release & distribution checklist for kairos-crypto-pq256.
# Prints exact, copy-pasteable commands for publishing to:
#   1. GitHub (MIT public repository)
#   2. npm (kairos-crypto-pq256 public package)
#   3. Hugging Face Hub (MIT model/dataset/spec card & repository)
#
# This script NEVER performs network calls, logins, or pushes.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(node -p "require('${REPO_ROOT}/js-npm/package.json').version" 2>/dev/null || echo '0.1.0')"
GITHUB_ORG="${GITHUB_ORG:-kairos-rails}"
REPO_NAME="${REPO_NAME:-kairos-crypto-pq256}"
HF_REPO_ID="${HF_REPO_ID:-${GITHUB_ORG}/${REPO_NAME}}"

cat <<EOF
========================================================================
 kairos-crypto-pq256 v${VERSION} — Open-Source MIT Publish Checklist (DRY-RUN)
========================================================================

[PRE-FLIGHT] Run full local verification & clean-room hygiene check:
  cd "${REPO_ROOT}"
  bash scripts/verify_all.sh
  git status -sb
  git log -n 3 --oneline

------------------------------------------------------------------------
 1. GitHub (MIT Public Repository)
------------------------------------------------------------------------
  # Authenticate once (if needed):
  gh auth login

  # Create public MIT repository and push local main + release tag:
  gh repo create ${GITHUB_ORG}/${REPO_NAME} \\
    --public \\
    --description "Zero-dependency MIT Hybrid Post-Quantum (ML-KEM-1024 + P-256) envelope, ARMv8.2 HW SHA-256 (>12 GiB/s), Canonical Key ID v2, and 1M-leaf RFC 6962 Merkle Audit Engine" \\
    --source "${REPO_ROOT}" \\
    --remote origin \\
    --push

  git tag -a v${VERSION} -m "kairos-crypto-pq256 v${VERSION} (MIT initial public release)"
  git push origin v${VERSION}

------------------------------------------------------------------------
 2. npm Registry (Public Package: ${REPO_NAME})
------------------------------------------------------------------------
  # Authenticate once (if needed):
  npm login

  # Inspect exact packed tarball contents before publishing:
  cd "${REPO_ROOT}/js-npm"
  npm test
  npm pack --dry-run

  # Publish publicly under MIT license:
  npm publish --access public

------------------------------------------------------------------------
 3. Hugging Face Hub (Public Repository + HUGGINGFACE_CARD.md)
------------------------------------------------------------------------
  # Authenticate once (if needed):
  huggingface-cli login

  # Create public repository (dataset or model card repo) and upload:
  huggingface-cli repo create ${REPO_NAME} --type dataset --yes
  cp "${REPO_ROOT}/HUGGINGFACE_CARD.md" /tmp/kairos_hf_README.md
  huggingface-cli upload ${HF_REPO_ID} "${REPO_ROOT}" . \\
    --repo-type dataset \\
    --exclude ".git/*" \\
    --commit-message "Release kairos-crypto-pq256 v${VERSION} (MIT)"
  huggingface-cli upload ${HF_REPO_ID} /tmp/kairos_hf_README.md README.md \\
    --repo-type dataset \\
    --commit-message "Set Hugging Face YAML card metadata for v${VERSION}"
  rm -f /tmp/kairos_hf_README.md

========================================================================
 DRY-RUN COMPLETE — Zero network requests, zero remotes modified.
========================================================================
EOF
