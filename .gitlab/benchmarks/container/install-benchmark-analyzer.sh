#!/usr/bin/env bash

set -ex

if [ -z "$CI_JOB_TOKEN" ]; then
  echo "Skip installation of benchmark_analyzer."
  exit 0
fi

# Enable access to benchmark-analyzer-core library from CI
git clone https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.ddbuild.io/DataDog/relenv-benchmark-analyzer /benchmark-analyzer
cd /benchmark-analyzer
sed -i "s#ssh://git@github.com/DataDog#https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.ddbuild.io/DataDog#g" setup.cfg
python -m venv .venv
. .venv/bin/activate
pip install .

# Remove CI_JOB_TOKEN from container image
sed -i "s#https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.ddbuild.io/DataDog#ssh://git@github.com/DataDog#g" setup.cfg

# Verify that benchmark_analyzer is installed correctly, or fail build
benchmark_analyzer --version
