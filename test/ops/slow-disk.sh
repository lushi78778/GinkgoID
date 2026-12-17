#!/usr/bin/env bash
# 仅在托管的临时 Linux runner 上创建私有回环卷，不接受外部设备路径。
set -euo pipefail
[[ ${RUNNER_ENVIRONMENT:-} == github-hosted && $(uname -s) == Linux ]]
umask 077
tmp=$(mktemp -d)
data=$tmp/data
name=gid-$(openssl rand -hex 8)
dev=/dev/mapper/$name
cleanup() {
    set +e
    if [[ -n ${created:-} ]]; then sudo dmsetup resume "$name" 2>/dev/null; fi
    if [[ -n ${pid:-} ]]; then kill "$pid"; wait "$pid"; fi
    if mountpoint -q "$data"; then sudo umount "$data" || exit 1; fi
    if [[ -n ${created:-} ]]; then sudo dmsetup remove "$name" || exit 1; fi
    if [[ -n ${loop:-} ]]; then sudo losetup -d "$loop" || exit 1; fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
if ! sudo modprobe dm_delay; then
    sudo apt-get update -qq
    sudo apt-get install -y "linux-modules-extra-$(uname -r)"
    sudo modprobe dm_delay
fi
go build -o "$tmp/op" ./src/cmd/ginkgoid
mkdir "$data"
truncate -s 256M "$tmp/disk.img"
loop=$(sudo losetup --find --show "$tmp/disk.img")
size=$(sudo blockdev --getsz "$loop")
normal="0 $size linear $loop 0"
sudo dmsetup create "$name" --table "$normal"
created=1
sudo udevadm settle
sudo mkfs.ext4 -q -E lazy_itable_init=0,lazy_journal_init=0 "$dev"
sudo mount "$dev" "$data"
sudo chown "$(id -u):$(id -g)" "$data"
findmnt -no SOURCE,FSTYPE --target "$data"
switch_table() {
    sudo dmsetup reload "$name" --table "$1"
    sudo dmsetup suspend "$name"
    sudo dmsetup resume "$name"
}
export GINKGOID_CONFIG_FILE=$tmp/config
cat >"$GINKGOID_CONFIG_FILE" <<CONFIG
GINKGOID_ISSUER=https://id.example.org
GINKGOID_DB_DRIVER=sqlite
GINKGOID_SQLITE_PATH=$data/core.db
GINKGOID_CORE_WEB=true
GINKGOID_CORE_JOBS=cleanup
GINKGOID_LISTEN_ADDR=127.0.0.1:18086
GINKGOID_METRICS_ADDR=127.0.0.1:19090
GINKGOID_EMAIL_HMAC_KEY_B64=$(openssl rand -base64 32)
GINKGOID_MFA_KEY_B64=$(openssl rand -base64 32)
CONFIG
"$tmp/op" init
"$tmp/op" serve >"$tmp/service.log" 2>&1 &
pid=$!
probe() {
    curl -sS --max-time 30 -H 'Host: id.example.org' -o /dev/null -w '%{http_code}' "http://127.0.0.1:18086/$1"
}
for i in {1..20}; do
    if [[ $(probe readyz) == 200 ]]; then break; fi
    sleep 1
done
test "$(probe readyz)" = 200
# 只延迟写，保留读路径。实测一次直接写，避免空跑被判通过。
switch_table "0 $size delay $loop 0 0 $loop 0 1500"
start=$(date +%s%3N)
dd if=/dev/zero of="$data/sample" bs=4096 count=1 oflag=direct status=none
elapsed=$(( $(date +%s%3N) - start ))
echo "direct_write_ms=$elapsed"
test "$elapsed" -ge 1400
# 跨过五秒缓存，首次失败保持就绪，连续两次才摘流。
for expected in 200 503; do
    sleep 6
    probe readyz >"$tmp/status" &
    request=$!
    sleep 0.3
    test "$(probe livez)" = 200
    wait "$request"
    echo "live=200 ready=$(cat "$tmp/status")"
    test "$(cat "$tmp/status")" = "$expected"
done
curl -fsS http://127.0.0.1:19090/metrics | grep -x 'ginkgoid_write_probe_errors_total 2'
switch_table "$normal"
sleep 6
test "$(probe readyz)" = 200
test "$(probe login)" = 200
kill -TERM "$pid"
wait "$pid"
pid=
"$tmp/op" doctor
python3 - "$data/core.db" <<'PY'
import sqlite3, sys
db = sqlite3.connect("file:" + sys.argv[1] + "?mode=ro", uri=True)
assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
assert not db.execute("SELECT 1 FROM offline_guards WHERE purpose='probe'").fetchall()
PY
echo "OPS01 recovered ready=200 login=200 integrity=ok"
