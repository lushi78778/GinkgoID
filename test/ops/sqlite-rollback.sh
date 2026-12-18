#!/usr/bin/env bash
# 从已发布标签构建旧版，演练全部在测试进程的独立数据目录中执行。
set -euo pipefail
cd "$(dirname "$0")/../.."
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
git archive v2.0.3 | tar -x -C "$dir"
(cd "$dir" && go build -buildvcs=false -o "$dir/ginkgoid-2.0.3" ./src/cmd/ginkgoid)
GINKGOID_TEST_SQLITE_203="$dir/ginkgoid-2.0.3" go test -count=1 -run '^TestSQLiteMigrationRollbackExercise$' -v ./src/cmd/ginkgoid
