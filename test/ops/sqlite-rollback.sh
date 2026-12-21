#!/usr/bin/env bash
# 从已发布标签构建旧版，演练全部在测试进程的独立数据目录中执行。
set -euo pipefail
cd "$(dirname "$0")/../.."
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
tags=(v2.0.3 v2.0.4)
if [[ "${1:-}" == "--include-2210" && $# == 1 ]]; then
  tags+=(v2.2.10)
  export GINKGOID_TEST_SQLITE_2210="$dir/ginkgoid-v2.2.10"
elif [[ $# != 0 ]]; then
  echo '用法：sqlite-rollback.sh [--include-2210]' >&2
  exit 2
fi
for tag in "${tags[@]}"; do
  mkdir "$dir/$tag"
  git archive "$tag" | tar -x -C "$dir/$tag"
  (cd "$dir/$tag" && go build -buildvcs=false -o "$dir/ginkgoid-$tag" ./src/cmd/ginkgoid)
done
GINKGOID_TEST_SQLITE_203="$dir/ginkgoid-v2.0.3" GINKGOID_TEST_SQLITE_204="$dir/ginkgoid-v2.0.4" \
  go test -count=1 -run '^TestSQLiteMigrationRollbackExercise$' -v ./src/cmd/ginkgoid
