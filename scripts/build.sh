#!/bin/sh
set -eu

version=$(cat VERSION)
if ! printf '%s\n' "$version" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$' ||
    [ "$(printf '%s\n' "$version" | wc -l)" -ne 1 ]; then
    echo "invalid VERSION" >&2
    exit 1
fi
revision=unknown
if git rev-parse --verify HEAD >/dev/null 2>&1; then
    revision=$(git rev-parse HEAD)
    if [ -n "$(git status --porcelain)" ]; then revision="$revision-dirty"; fi
fi
if [ "${GITHUB_REF_TYPE:-}" = tag ]; then
    [ "$version" = "$GITHUB_REF_NAME" ] && [ "$revision" = "$GITHUB_SHA" ] || {
        echo "tag, VERSION and clean checkout must match" >&2
        exit 1
    }
fi
pkg=github.com/apus-run/authzly/internal/buildinfo
flags="-X $pkg.version=$version -X $pkg.revision=$revision"
mkdir -p bin
if [ "$1" = build ]; then
    exec go build -mod=readonly -trimpath -buildvcs=false -ldflags "$flags" -o bin/authzly ./cmd/server
fi
[ "$1" = release ] || exit 2
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
umask 022
mkdir -p "$stage/bin" "$stage/configs" "$stage/docs" "$stage/scripts" bin/release
cp VERSION CHANGELOG.md "$stage/"
cp configs/production.example.yaml "$stage/configs/"
cp docs/release.md "$stage/docs/"
mkdir -p "$stage/scripts/monitoring" "$stage/migrations" "$stage/api"
cp scripts/monitoring/*.yml "$stage/scripts/monitoring/"
cp migrations/*.sql "$stage/migrations/"
cp api/contract.sha256 "$stage/api/"
while read -r _ path; do
    mkdir -p "$stage/$(dirname "$path")"
    cp "$path" "$stage/$path"
done < api/contract.sha256
printf '%s\n' "$revision" > "$stage/REVISION"
export CGO_ENABLED=0 GOOS=linux COPYFILE_DISABLE=1
for arch in amd64 arm64; do
    GOARCH=$arch go build -mod=readonly -trimpath -buildvcs=false -ldflags "-s -w $flags" \
        -o "$stage/bin/" ./cmd/server ./cmd/authzctl ./cmd/migrate ./cmd/bootstrap-admin
    mv "$stage/bin/server" "$stage/bin/authzly"
    tar -czf "bin/release/authzly-$version-linux-$arch.tar.gz" -C "$stage" \
        bin migrations api configs scripts docs VERSION REVISION CHANGELOG.md
done
cd bin/release
shasum -a 256 "authzly-$version-linux-amd64.tar.gz" "authzly-$version-linux-arm64.tar.gz" > SHA256SUMS
shasum -a 256 -c SHA256SUMS
