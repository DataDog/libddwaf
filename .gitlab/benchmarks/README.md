# Microbenchmarks

The CI jobs build and run `waf_benchmark` (the libddwaf microbenchmark harness) for the candidate commit and the merge-base baseline, then compare the two. The suite lives in this repo: `.gitlab/benchmarks/` holds the CI image (`container/`) and the step scripts (`steps/`); the scenarios and the harness itself live in `benchmark/`.

## Add a benchmark

Add a scenario JSON to `benchmark/scenarios/` and it runs. See `global-benchmark.json` for the format: a `scenario` name, `max_cycles`, and the WAF `ruleset` to measure.

## Update a benchmark

Edit the scenario JSON in `benchmark/scenarios/`. It runs in CI like any other change.

## Mark a benchmark flaky

There is no flaky mechanism in this suite. To quarantine a noisy scenario, move its JSON out of `benchmark/scenarios/` and say why in the PR.

## Run locally

Build and run the way the CI step does:

```bash
mkdir build && cd build
cmake .. -DCMAKE_BUILD_TYPE=Release -DLIBDDWAF_ENABLE_LTO=ON
make -j "$(nproc)" waf_benchmark
benchmark/waf_benchmark --scenarios=../benchmark/scenarios --iterations=2000 --format=json --output=results.json --fixtures=random
```

CI pins the run to a CPU with `taskset --cpu-list 32`; locally that flag is optional. The `benchmark-clang-pgo` job builds with clang-19 plus PGO instead; see `.gitlab/benchmarks/steps/run-benchmarks-pgo.sh` for the exact flags.

## CI image

Built from `.gitlab/benchmarks/container/` by the manual `build-benchmark-ci-images` job. After a green build, pin the printed `registry.ddbuild.io/ci/benchmarking-platform:libddwaf-<pipeline id>` tag as `MICROBENCHMARKS_CI_IMAGE` in `.gitlab/benchmarks.yml`.
