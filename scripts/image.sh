#!/bin/sh
# Build only from the two archives that passed the release checks.
set -eu
version=$(cat VERSION)
(cd bin/release && shasum -a 256 -c SHA256SUMS)
revision=$(tar -xOf "bin/release/authzly-$version-linux-amd64.tar.gz" REVISION)
test "$revision" = "$(tar -xOf "bin/release/authzly-$version-linux-arm64.tar.gz" REVISION)"
case "$1" in
    oci) set -- --output type=oci,dest=bin/authzly.oci.tar -t "authzly:$version" ;;
    smoke)
        image="authzly-smoke:$$"
        docker buildx build --load -t "$image" -f Dockerfile --build-arg VERSION="$version" --build-arg REVISION="$revision" bin/release
        trap 'docker image rm "$image" >/dev/null' EXIT
        test "$(docker inspect -f '{{.Config.User}}' "$image")" = 65532:65532
        for cmd in authzly authzctl migrate bootstrap-admin; do
            actual=$(docker run --rm --read-only --network none --entrypoint "/bin/$cmd" "$image" --version)
            test "$actual" = "authzly $version ($revision)"
        done
        exit 0 ;;
    push)
        test "$GITHUB_REF" = "refs/tags/$version"
        test "$GITHUB_SHA" = "$revision"
        set -- --push -t "ghcr.io/apus-run/authzly:$version" ;;
    *) exit 2 ;;
esac
docker buildx build --platform linux/amd64,linux/arm64 -f Dockerfile \
    --build-arg VERSION="$version" --build-arg REVISION="$revision" "$@" bin/release
