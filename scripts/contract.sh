#!/bin/sh
# Hash the full file set, including paths. A new RPC file must also fail the freeze.
set -eu
export LC_ALL=C
find api/proto api/openapi api/gen -type f \( -name '*.proto' -o -name '*.yaml' -o -name '*.json' -o -name '*.go' \) | sort | while IFS= read -r file; do
    shasum -a 256 "$file"
done
