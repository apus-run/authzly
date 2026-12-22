#!/bin/sh
set -eu

GO_FILES=$(find . -type f -name '*.go' -not -path './.git/*' -not -path './.idea/*')
if [ -z "$GO_FILES" ]; then
  exit 0
fi

if command -v goimports >/dev/null 2>&1; then
  goimports -l -w $GO_FILES
fi

if command -v gofumpt >/dev/null 2>&1; then
  gofumpt -l -w $GO_FILES
else
  gofmt -s -w $GO_FILES
fi
