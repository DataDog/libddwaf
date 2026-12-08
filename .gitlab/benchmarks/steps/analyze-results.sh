#!/usr/bin/env bash

set -ex

# Benchmark analyzer config

export UNCONFIDENCE_THRESHOLD=3
export DISABLE_NHST=1
export CI_TYPE=theoretical
export MD_REPORT_ONLY_CHANGES=1

CPU_MODEL=$(cat "$ARTIFACTS_DIR/lscpu.txt" | grep -Eo 'Model name: .*' | sed 's/Model name://' | awk '{$1=$1;print}')
CI_JOB_DATE=$(date +%s)

if [ -z "$CPU_MODEL" ]; then
  echo "FAIL! Failed to extract CPU_MODEL from lscpu.txt"
  exit 1
fi

# -- Analyze candidate branch results

CANDIDATE_BRANCH=$UPSTREAM_BRANCH
CANDIDATE_SRC="/app/candidate/"
CANDIDATE_RESULTS="$ARTIFACTS_DIR/candidate.json"

# Get commit SHA for candidate branch
cd "$CANDIDATE_SRC"
CANDIDATE_COMMIT_SHA=$(git rev-parse --short HEAD)
CANDIDATE_COMMIT_DATE=$(git show -s --format=%ct $CANDIDATE_COMMIT_SHA)

cat "$CANDIDATE_RESULTS" | \
    jq --arg CONFIG "candidate" \
       --arg CPU_MODEL "$CPU_MODEL" \
       --arg CI_JOB_DATE "$CI_JOB_DATE" \
       --arg CI_JOB_ID "$CI_JOB_ID" \
       --arg CI_PIPELINE_ID "$CI_PIPELINE_ID" \
       --arg CANDIDATE_COMMIT_SHA "$CANDIDATE_COMMIT_SHA" \
       --arg CANDIDATE_COMMIT_DATE "$CANDIDATE_COMMIT_DATE" \
       --arg CANDIDATE_BRANCH "$CANDIDATE_BRANCH" \
      '.benchmarks[].parameters += {"config":$CONFIG,"cpu_model":$CPU_MODEL,"ci_job_date":$CI_JOB_DATE,"ci_job_id":$CI_JOB_ID,"ci_pipeline_id":$CI_PIPELINE_ID,"git_commit_sha":$CANDIDATE_COMMIT_SHA,"git_commit_date":$CANDIDATE_COMMIT_DATE,"git_branch":$CANDIDATE_BRANCH}' > "$ARTIFACTS_DIR/candidate.converted.json"

benchmark_analyzer analyze \
  --format=md \
  --outpath="$ARTIFACTS_DIR/candidate-analysis.md" \
 "$ARTIFACTS_DIR/candidate.converted.json"

# -- Analyze baseline branch results

BASELINE_SRC="/app/baseline/"
if [ -d $BASELINE_SRC ]; then
  BASELINE_BRANCH=$(github-find-merge-into-branch --for-repo="$UPSTREAM_PROJECT_NAME" --for-pr="$UPSTREAM_BRANCH" || :)
  BASELINE_RESULTS="$ARTIFACTS_DIR/baseline.json"

  # Get commit SHA for baseline branch
  cd "$BASELINE_SRC"
  BASELINE_COMMIT_SHA=$(git rev-parse --short HEAD)
  BASELINE_COMMIT_DATE=$(git show -s --format=%ct $BASELINE_COMMIT_SHA)

  cat "$BASELINE_RESULTS" | \
    jq --arg CONFIG "baseline" \
       --arg CPU_MODEL "$CPU_MODEL" \
       --arg CI_JOB_DATE "$CI_JOB_DATE" \
       --arg CI_JOB_ID "$CI_JOB_ID" \
       --arg CI_PIPELINE_ID "$CI_PIPELINE_ID" \
       --arg BASELINE_COMMIT_SHA "$BASELINE_COMMIT_SHA" \
       --arg BASELINE_COMMIT_DATE "$BASELINE_COMMIT_DATE" \
       --arg BASELINE_BRANCH "$BASELINE_BRANCH" \
      '.benchmarks[].parameters += {"config":$CONFIG,"cpu_model":$CPU_MODEL,"ci_job_date":$CI_JOB_DATE,"ci_job_id":$CI_JOB_ID,"ci_pipeline_id":$CI_PIPELINE_ID,"git_commit_sha":$BASELINE_COMMIT_SHA,"git_commit_date":$BASELINE_COMMIT_DATE,"git_branch":$BASELINE_BRANCH}' > "$ARTIFACTS_DIR/baseline.converted.json"

  benchmark_analyzer analyze \
    --format=md \
    --outpath="$ARTIFACTS_DIR/baseline-analysis.md" \
   "$ARTIFACTS_DIR/baseline.converted.json"
fi


# -- Compare results between baseline and candidate branches

if [ -d $BASELINE_SRC ]; then
  benchmark_analyzer compare pairwise \
    --baseline='{"config":"baseline"}' \
    --candidate='{"config":"candidate"}' \
    --format=md-nodejs \
    --outpath="$ARTIFACTS_DIR/comparison-baseline-vs-candidate.md" \
   "$ARTIFACTS_DIR/baseline.converted.json" "$ARTIFACTS_DIR/candidate.converted.json"
fi
