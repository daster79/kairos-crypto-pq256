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

  # Create public MIT repository and push local main + release tags (root + Go submodule):
  gh repo create ${GITHUB_ORG}/${REPO_NAME} \\
    --public \\
    --description "Zero-dependency MIT Hybrid Post-Quantum (ML-KEM-1024 + P-256) envelope, ARMv8-A FEAT_SHA256 HW SHA-256 (>12 GiB/s), Canonical Key ID v2, and 1M-leaf RFC 6962 Merkle Audit Engine" \\
    --source "${REPO_ROOT}" \\
    --remote origin \\
    --push

  git tag -a v${VERSION} -m "kairos-crypto-pq256 v${VERSION} (MIT initial public release)"
  git tag -a go/v${VERSION} -m "kairos-crypto-pq256 Go module go/v${VERSION} (MIT initial public release)"
  git push origin v${VERSION} go/v${VERSION}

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

  # Create public dataset repository under ${HF_REPO_ID}:
  huggingface-cli repo create ${HF_REPO_ID} --type dataset --yes

  # Stage a clean, tracked-files-only export via git archive (prevents leaking untracked build artifacts):
  HF_STAGE="\$(mktemp -d)"
  git -C "${REPO_ROOT}" archive --format=tar HEAD | tar -x -C "\${HF_STAGE}"
  mv "\${HF_STAGE}/README.md" "\${HF_STAGE}/OVERVIEW.md"
  cp "\${HF_STAGE}/HUGGINGFACE_CARD.md" "\${HF_STAGE}/README.md"

  huggingface-cli upload ${HF_REPO_ID} "\${HF_STAGE}" . \\
    --repo-type dataset \\
    --commit-message "Release kairos-crypto-pq256 v${VERSION} (MIT)"
  rm -rf "\${HF_STAGE}"

========================================================================
 DRY-RUN COMPLETE — Zero network requests, zero remotes modified.
========================================================================
EOF
