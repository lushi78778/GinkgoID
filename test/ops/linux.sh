#!/bin/bash
# 创建独立 Linux 卷，避免宿主文件共享层改写 UID 和权限。只清理本次创建的资源。
set -euo pipefail
cd "$(dirname "$0")/../.."
name=gidbeta$(openssl rand -hex 6)
tool=nginx:1.27-alpine
dir=$(mktemp -d)
cleanup(){
 docker rm -f "$name-op" "$name-db" >/dev/null 2>&1 || true
 docker network rm "$name" >/dev/null 2>&1 || true
 docker volume rm "$name" >/dev/null 2>&1 || true
 docker image rm "$name" >/dev/null 2>&1 || true
 rm -f "$dir"/{Dockerfile,ginkgoid,previous,config,dsn,ca.pem,key.pem,err,login}
 rmdir "$dir"
}
trap cleanup EXIT
case $(docker info --format '{{.Architecture}}') in
 aarch64|arm64) arch=arm64;;
 x86_64|amd64) arch=amd64;;
 *) exit 2;;
esac
docker info --format '{{.OSType}} {{.Architecture}} {{.KernelVersion}}'
GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -o "$dir/ginkgoid" ./src/cmd/ginkgoid
cat >"$dir/Dockerfile" <<'BUILD'
FROM scratch
COPY ginkgoid /ginkgoid
USER 10001:10001
ENTRYPOINT ["/ginkgoid"]
BUILD
previous=${GINKGOID_TEST_PREVIOUS_BINARY:-}
if [ -n "$previous" ]; then
 # 候选版和上一版在同一隔离数据卷上顺序启动。上一版二进制由操作者按目标架构构建。
 install -m 0755 "$previous" "$dir/previous"
 echo 'COPY previous /previous' >>"$dir/Dockerfile"
fi
docker build --network=none -q -t "$name" "$dir"
docker network create --internal "$name" >/dev/null
docker volume create "$name" >/dev/null
pw=$(openssl rand -hex 16)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$name-db" -addext "subjectAltName=DNS:$name-db" -keyout "$dir/key.pem" -out "$dir/ca.pem" 2>/dev/null
echo "ginkgo:$pw@tcp($name-db:3306)/ginkgoid_test?tls=true" >"$dir/dsn"
helper(){ docker run --rm -i --network none -v "$name:/work" --entrypoint sh "$tool" -ec "$1"; }
helper 'mkdir /work/data /work/tls;chown 10001:10001 /work/data;chmod 700 /work/data'
helper 'cat >/work/tls/ca.pem' <"$dir/ca.pem"
helper 'cat >/work/tls/key.pem;chown 999:999 /work/tls/key.pem;chmod 600 /work/tls/key.pem' <"$dir/key.pem"
helper 'cat >/work/dsn;chown 10001:10001 /work/dsn;chmod 600 /work/dsn' <"$dir/dsn"
docker run -d --name "$name-db" --network "$name" -v "$name:/fixture:ro" -e MYSQL_ROOT_PASSWORD="$(openssl rand -hex 20)" -e MYSQL_USER=ginkgo -e MYSQL_PASSWORD="$pw" -e MYSQL_DATABASE=ginkgoid_test mysql:8.4 --ssl-key=/fixture/tls/key.pem --ssl-cert=/fixture/tls/ca.pem --ssl-ca=/fixture/tls/ca.pem >/dev/null
op(){ docker run --network "$name" --read-only --cap-drop ALL --security-opt no-new-privileges --memory 512m --cpus 2 -v "$name:/work:ro" --mount "type=volume,src=$name,dst=/data,volume-subpath=data" -e GINKGOID_CONFIG_FILE=/work/config "$@"; }
start(){ op -d --name "$name-op" "$name" serve >/dev/null; }
probe(){ docker run --rm --network "container:$name-op" --entrypoint wget "$tool" --header "Host: id.example.org" -q -T 3 -O - "http://127.0.0.1:$1"; }
ready(){ for i in {1..20}; do if probe 8080/readyz;then return;fi;sleep 1;done;docker logs "$name-op";return 1; }
for driver in sqlite mysql;do
 {
 echo GINKGOID_ISSUER=https://id.example.org
 echo GINKGOID_DB_DRIVER=$driver
 echo GINKGOID_CORE_WEB=true
 echo GINKGOID_CORE_JOBS=cleanup
 echo GINKGOID_METRICS_ADDR=127.0.0.1:9090
 echo GINKGOID_EMAIL_HMAC_KEY_B64=$(openssl rand -base64 32)
 echo GINKGOID_MFA_KEY_B64=$(openssl rand -base64 32)
 if [ "$driver" = sqlite ];then echo GINKGOID_SQLITE_PATH=/data/core.db
 else echo GINKGOID_MYSQL_DSN_FILE=/work/dsn;echo GINKGOID_MYSQL_TLS_CA_FILE=/work/tls/ca.pem;fi
 } >"$dir/config"
 helper 'cat >/work/config;chown 0:0 /work/config;chmod 600 /work/config' <"$dir/config"
 if op --rm "$name" init >"$dir/err" 2>&1; then exit 1;fi
 grep -q 'permission denied' "$dir/err" || { head -2 "$dir/err";exit 1; }
 if grep -q "$pw" "$dir/err";then exit 1;fi
 helper 'chown 10001:10001 /work/config'
 if [ "$driver" = mysql ];then
 for i in {1..45};do if docker exec "$name-db" mysqladmin ping -h127.0.0.1 --silent >/dev/null 2>&1;then break;fi;sleep 1;done
 fi
 if [ -n "$previous" ]; then
  op --rm --entrypoint /previous "$name" init
  op --rm --entrypoint /previous "$name" bootstrap create rcowner >/dev/null
  op -d --entrypoint /previous --name "$name-op" "$name" serve >/dev/null
  ready
  docker stop "$name-op" >/dev/null
  test "$(docker inspect "$name-op" --format '{{.State.ExitCode}}')" = 0
  docker rm "$name-op" >/dev/null
  op --rm "$name" migrate plan
  # 只有旧库中确有待设置管理员，候选版才能补发票据。票据不进入日志。
  op --rm "$name" bootstrap reissue >/dev/null
  echo "$driver upgrade PASS"
 else
  op --rm "$name" init
 fi
 op --rm "$name" doctor
 start;ready;probe 8080/livez
 probe 9090/metrics |grep -q ginkgoid_db_in_use
 probe 8080/login >"$dir/login"
 grep -q '登录 GinkgoID' "$dir/login"
 if probe 8080/metrics >"$dir/err" 2>&1;then exit 1;fi
 grep -q '404' "$dir/err"
 if [ "$driver" = mysql ];then
 docker stop "$name-db" >/dev/null
 if probe 8080/readyz;then exit 1;fi
 probe 8080/livez
 docker start "$name-db" >/dev/null
 # 原命名锁随连接消失，必须由新进程重新取得。
 docker stop "$name-op" >/dev/null;docker rm "$name-op" >/dev/null
 for i in {1..45};do if docker exec "$name-db" mysqladmin ping -h127.0.0.1 --silent >/dev/null 2>&1;then break;fi;sleep 1;done
 start;ready
 fi
 docker stop "$name-op" >/dev/null
 docker inspect "$name-op" --format '{{.Config.User}} readonly={{.HostConfig.ReadonlyRootfs}} exit={{.State.ExitCode}}'
 test "$(docker inspect "$name-op" --format '{{.State.ExitCode}}')" = 0
 docker rm "$name-op" >/dev/null
 echo "$driver PASS"
 if [ -n "$previous" ]; then
  # 旧版重新接管新版使用过的同一隔离库，核对程序回退无需还原旧快照。
  op --rm --entrypoint /previous "$name" doctor
  op --rm --entrypoint /previous "$name" bootstrap reissue >/dev/null
  op -d --entrypoint /previous --name "$name-op" "$name" serve >/dev/null
  ready
  probe 8080/login >"$dir/login"
  grep -q '登录 GinkgoID' "$dir/login"
  docker stop "$name-op" >/dev/null
  test "$(docker inspect "$name-op" --format '{{.State.ExitCode}}')" = 0
  docker rm "$name-op" >/dev/null
  echo "$driver rollback PASS"
 fi
done
