#!/usr/bin/env bash

name=$1;
if [ $# -eq 0 ]; then
  name="$(basename $CC | sed 's/-.*//g')"
fi

cat "$ARTIFACTS_DIR/comparison-baseline-vs-candidate.md" | pr-commenter --for-repo="$UPSTREAM_PROJECT_NAME" --for-pr="$UPSTREAM_BRANCH" --header="Benchmarks $name" --on-duplicate=replace
