#!/usr/bin/env bash
# gen-proto.sh regenerates core/proto/messages.pb.go from messages.proto.
#
# Toolchain pinning:
#   - protoc-gen-go is built from core/go.mod, so the plugin version always matches the
#     google.golang.org/protobuf runtime the module compiles against.
#   - buf (the compiler front-end) is pinned below; bump it deliberately when upgrading.
#
# Usage: scripts/gen-proto.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
proto_dir="$root/core/proto"
buf_version="v1.75.0"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# On Windows the plugin must carry its .exe suffix (buf resolves it through PATH/PATHEXT).
plugin="$tmp/protoc-gen-go$(go env GOEXE)"

echo "== building protoc-gen-go from core/go.mod =="
( cd "$root/core" && GOWORK=off go build -o "$plugin" google.golang.org/protobuf/cmd/protoc-gen-go )

echo "== generating ${proto_dir#"$root"/}/messages.pb.go (buf ${buf_version}) =="
( cd "$proto_dir" && GOWORK=off PATH="$tmp:$PATH" go run "github.com/bufbuild/buf/cmd/buf@${buf_version}" generate )

# protoc-gen-go stamps the invoking compiler's version into the header. buf reports it
# inconsistently (through `go run` on CI it comes out as "(unknown)"), so a clean checkout failed
# the "generated proto is up to date" gate on a version banner alone. Pin that constant line to the
# buf version above: the generated Go code is byte-identical everywhere.
awk -v ver="$buf_version" 'NR == 4 { print "// \tprotoc        (buf " ver ")"; next } { print }' \
    "$proto_dir/messages.pb.go" > "$proto_dir/messages.pb.go.tmp"
mv "$proto_dir/messages.pb.go.tmp" "$proto_dir/messages.pb.go"

echo "== done =="
