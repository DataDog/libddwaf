#!/usr/bin/env bash

set -ex

if [ -z "$CI_JOB_TOKEN" ]; then
  echo "Skip installation of Github tools."
  exit 0
fi

git clone https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.ddbuild.io/DataDog/benchmarking-platform-tools /benchmarking-platform-tools

cd /benchmarking-platform-tools/github-tools
./install.sh
