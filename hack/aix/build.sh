#!/usr/bin/env bash
#
# Builds trivy for AIX (ppc64).
#
# Some dependencies do not support AIX yet. deps.patch holds what they need.
# This script applies it to copies of those modules and builds against the
# copies through a temporary go.mod, so neither the repository nor the module
# cache is modified.
#
# If the patch stops applying after a dependency update, fix deps.patch: its
# paths are vendor/<module>/<file>.
#
# Usage: hack/aix/build.sh [output]        (default: ./trivy-aix)
#        GOOS=linux GOARCH=s390x hack/aix/build.sh out
#            builds the same sources for big-endian Linux, to test without AIX
set -euo pipefail

cd "$(dirname "$0")/../.."
out=${1:-trivy-aix}
patch=$PWD/hack/aix/deps.patch
export GOOS=${GOOS:-aix} GOARCH=${GOARCH:-ppc64} CGO_ENABLED=0 GOFLAGS=-mod=mod

# sqlite3_dotlk: AIX has no locks that the default SQLite VFS can use.
# bbolt_little_endian: read the published vulnerability DB on any big-endian
# host; implied on AIX.
tags=sqlite3_dotlk,bbolt_little_endian

# Every module that deps.patch touches.
modules=(
	github.com/containerd/containerd/v2
	github.com/containerd/continuity
	github.com/containerd/fifo
	github.com/go-git/go-billy/v5
	github.com/go-git/go-git/v5
	github.com/moby/sys/mountinfo
	github.com/moby/sys/signal
	github.com/moby/sys/user
	github.com/moby/term
	github.com/owenrumney/squealer
	go.etcd.io/bbolt
)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp go.mod go.sum "$work/"
go mod download "${modules[@]}"
for m in "${modules[@]}"; do
	dir=$(go list -m -f '{{.Dir}}' "$m")
	mkdir -p "$work/mods/$m"
	cp -R "$dir/." "$work/mods/$m/"
	go mod edit -replace="$m=$work/mods/$m" "$work/go.mod"
done
chmod -R u+w "$work/mods"
patch -s -p2 -d "$work/mods" <"$patch"

go build -modfile="$work/go.mod" -tags "$tags" -trimpath -ldflags "-s -w" -o "$out" ./cmd/trivy
echo "Built $out ($GOOS/$GOARCH)"
