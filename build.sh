#!/usr/bin/env sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$ROOT"
mkdir -p dist
for target in windows/amd64 windows/arm64 linux/amd64 linux/arm64 darwin/amd64 darwin/arm64; do
  GOOS=${target%/*}; GOARCH=${target#*/}; ext=
  [ "$GOOS" = windows ] && ext=.exe
  output="dist/port-check-${GOOS}-${GOARCH}${ext}"
  echo "Building ${output}"
  CGO_ENABLED=0 GOOS="$GOOS" GOARCH="$GOARCH" go build -trimpath -ldflags='-s -w' -o "$output" .
done
