#!/usr/bin/env bash
# SYNTHETIC EXAMPLE ONLY - the token below is fake and unusable.
# This models a secret passed on the command line, where it can land in shell
# history, process listings, and CI logs.
set -euo pipefail

export DEPLOY_TOKEN="ghp_lab05synthetic000000000000"
echo "deploying with token $DEPLOY_TOKEN"
