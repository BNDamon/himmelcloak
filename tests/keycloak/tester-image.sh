#!/usr/bin/env bash
# Himmelcloak native Keycloak authentication
# Copyright (C) 2026 Damon Bun, Joshua Conklin, Kevin Torrecampo,
# Aidan Garske, Harrison Barrett, and Harman Samra
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail

repo=$(cd "$(dirname "$0")/../.." && pwd)
distro=${DISTRO:-}
engine=${CONTAINER:-docker}

if [[ -z "$distro" ]]; then
    # TESTER_CACHE names a registry repository holding images tagged by a hash of their build inputs.
    if [[ -n "${TESTER_CACHE:-}" ]]; then
        inputs=$(cat "$repo/tests/build/Dockerfile" "$repo/scripts/build-native.sh" | git hash-object --stdin)
        prebuilt="$TESTER_CACHE:tester-$(uname -m)-${inputs:0:16}"
        if "$engine" pull "$prebuilt"; then
            exec "$engine" tag "$prebuilt" docker.io/library/himmelcloak-tester:ci
        fi
        echo "No prebuilt $prebuilt; building the tester image." >&2
    fi
    "$engine" compose -f "$repo/tests/keycloak/docker-compose.yml" build tester
    if [[ -n "${TESTER_CACHE:-}" && -n "${TESTER_CACHE_PUSH:-}" ]]; then
        "$engine" tag himmelcloak-tester:ci "$prebuilt"
        "$engine" push "$prebuilt"
    fi
    exit 0
fi

extra_repo=
case "$distro" in
    debian-12) file=Dockerfile.apt base=docker.io/library/debian:12 ;;
    ubuntu-24.04) file=Dockerfile.apt base=docker.io/library/ubuntu:24.04 ;;
    opensuse-leap-16.0) file=Dockerfile.zypper base=docker.io/opensuse/leap:16.0 ;;
    opensuse-tumbleweed) file=Dockerfile.zypper base=docker.io/opensuse/tumbleweed ;;
    sle-bci-16.0)
        file=Dockerfile.zypper base=registry.suse.com/bci/bci-base:16.0
        extra_repo=https://download.opensuse.org/distribution/leap/16.0/repo/oss/
        ;;
    rockylinux-9) file=Dockerfile.dnf base=docker.io/library/rockylinux:9 ;;
    fedora) file=Dockerfile.dnf base=docker.io/library/fedora:latest ;;
    *) echo "unknown DISTRO: $distro" >&2; exit 2 ;;
esac

# The distro Dockerfiles install the x86-64 rustup, so build for amd64 everywhere.
exec "$engine" build --platform linux/amd64 \
    -f "$repo/.github/docker/himmelcloak-ci/$file" \
    --build-arg "BASE=$base" --build-arg "EXTRA_REPO=$extra_repo" \
    -t "himmelcloak-tester:$distro" "$repo"
