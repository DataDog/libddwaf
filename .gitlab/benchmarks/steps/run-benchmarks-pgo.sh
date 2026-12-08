#!/usr/bin/env bash

set -ex

suffix="$(basename $CC | sed 's/-.*//g')-pgo"

# -- Candidate release

CANDIDATE_SRC="/app/candidate/"
CANDIDATE_BRANCH=$UPSTREAM_BRANCH
CANDIDATE_COMMIT_SHA=$UPSTREAM_COMMIT_SHA

# Clone your candidate release
git clone --branch $CANDIDATE_BRANCH https://github.com/DataDog/libddwaf/ "$CANDIDATE_SRC" && \
  cd "$CANDIDATE_SRC" && \
  git checkout $CANDIDATE_COMMIT_SHA

# Run benchmarks for candidate release
if [ -f ./benchmark/scripts/build_with_pgo.sh ]; then
  # Run benchmarks for candidate release
  ./benchmark/scripts/build_with_pgo.sh
  cd build
else
  mkdir build; cd build
  cmake .. -DCMAKE_BUILD_TYPE=Release -DLIBDDWAF_ENABLE_LTO=ON
  make -j $(nproc) waf_benchmark
fi

taskset --cpu-list 32 benchmark/waf_benchmark --scenarios=../benchmark/scenarios --iterations=2000 --format=json --output="$ARTIFACTS_DIR/candidate.json" --fixtures="random"

# Add compiler suffix to scenarios
sed -i "s/scenario\":\"\([^\"]*\)\"/scenario\":\"\1.$suffix\"/g" "$ARTIFACTS_DIR/candidate.json"

# -- Baseline release

BASELINE_SRC="/app/baseline/"
BASELINE_BRANCH=$(github-find-merge-into-branch --for-repo="$UPSTREAM_PROJECT_NAME" --for-pr="$UPSTREAM_BRANCH" || :)

if [ ! -z "$BASELINE_BRANCH" ]; then
  cd "$CANDIDATE_SRC"
  BASELINE_COMMIT_SHA=$(git merge-base origin/$BASELINE_BRANCH origin/$CANDIDATE_BRANCH)

  # Clone your baseline release
  git clone --branch $BASELINE_BRANCH https://github.com/DataDog/libddwaf/ "$BASELINE_SRC" && \
    cd "$BASELINE_SRC" && \
    git checkout $BASELINE_COMMIT_SHA

  # Run benchmarks for baseline release
  if [ -f ./benchmark/scripts/build_with_pgo.sh ]; then
    # Run benchmarks for candidate release
    ./benchmark/scripts/build_with_pgo.sh
    cd build
  else
    mkdir build; cd build
    cmake .. -DCMAKE_BUILD_TYPE=Release -DLIBDDWAF_ENABLE_LTO=ON
    make -j $(nproc) waf_benchmark
  fi

  taskset --cpu-list 32 benchmark/waf_benchmark --scenarios=../benchmark/scenarios --iterations=2000 --format=json --output="$ARTIFACTS_DIR/baseline.json" --fixtures="random"

    # Add compiler suffix to scenarios
    sed -i "s/scenario\":\"\([^\"]*\)\"/scenario\":\"\1.$suffix\"/g" "$ARTIFACTS_DIR/baseline.json"
fi
