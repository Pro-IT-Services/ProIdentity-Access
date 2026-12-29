#!/usr/bin/env sh
set -eu
. "$(dirname "$0")/common.sh"

ensure_env
find_image
cd "$PROJECT_DIR"
refuse_older_source
build_image

