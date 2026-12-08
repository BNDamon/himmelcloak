#!/usr/bin/env bash
# Himmelcloak PAM stack tests (load smoke test and conversation round trip).
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

task_repo_root="$(cd -- "${1:-$PWD}" && pwd -P)"
task_image="himmelcloak-tester:ci"
engine="${CONTAINER:-docker}"

if ! command -v "$engine" >/dev/null 2>&1; then
    printf 'Required development tool is missing: %s\n' "$engine" >&2
    exit 1
fi

# Reuse the tester image make image built; Podman keeps no layers to rebuild it from.
if ! "$engine" image inspect "$task_image" >/dev/null 2>&1; then
    printf 'Building the tester image...\n'
    "$engine" build \
        --file "$task_repo_root/tests/build/Dockerfile" \
        --tag "$task_image" \
        "$task_repo_root"
fi

printf 'Building and testing the PAM module inside one disposable container...\n'
"$engine" run --rm \
    --volume "$task_repo_root:/work:ro,z" \
    --env CARGO_TARGET_DIR=/tmp/himmelcloak-target \
    --env CARGO_NET_RETRY=10 \
    --workdir /work \
    "$task_image" bash -c '
        set -euo pipefail

        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
            --no-install-recommends libpam0g-dev >/dev/null

        exec bash /work/crates/pam_himmelcloak/tests/run-pam-stack-tests.sh /work
    '
