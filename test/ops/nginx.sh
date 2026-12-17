#!/bin/sh
# 使用真实 HTTPS 和 limit_req，仅绑定回环随机端口。静态资源代替上游。
set -eu
cd "$(dirname "$0")/../.."
dir=$(mktemp -d)
cid=
cleanup() {
  if [ -n "$cid" ]; then docker stop "$cid" >/dev/null; fi
  rm -f "$dir/cert.pem" "$dir/key.pem" "$dir/nginx.conf"
  rmdir "$dir"
}
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=127.0.0.1' -addext 'subjectAltName=IP:127.0.0.1' -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
cat > "$dir/nginx.conf" <<'CONF'
events {}
http {
  include /var/www/ginkgoid-errors/rate-limit-map.conf;
  limit_req_zone $ginkgoid_rate_limit_ip zone=entry:1m rate=1r/m;
  server {
    listen 443 ssl;
    ssl_certificate /fixture/cert.pem;
    ssl_certificate_key /fixture/key.pem;
    include /var/www/ginkgoid-errors/rate-limit-errors.conf;
    location / { limit_req zone=entry; root /usr/share/nginx/html; }
  }
}
CONF
cid=$(docker run --rm -d -p 127.0.0.1::443 -v "$dir:/fixture:ro" -v "$PWD/deploy/nginx:/var/www/ginkgoid-errors:ro" nginx:1.27-alpine nginx -c /fixture/nginx.conf -g 'daemon off;')
export PORT=$(docker port "$cid" 443/tcp|cut -d: -f2)
python3 - "$dir/cert.pem" <<'PY'
import http.client,ssl,time,sys,os,json
ctx=ssl.create_default_context(cafile=sys.argv[1])
def get(path,headers):
    conn=http.client.HTTPSConnection('127.0.0.1',int(os.environ['PORT']),context=ctx,timeout=3)
    try:
        conn.request('GET',path,headers=headers)
        r=conn.getresponse()
        return r,r.read()
    finally:
        conn.close()
for i in range(30):
    try:
        assert get('/index.html',{})[0].status==200
        break
    except OSError:
        time.sleep(.2)
else:
    raise RuntimeError('Nginx 未就绪')
for path in ['/token','/revoke','/userinfo','/introspect','/jwks.json','/.well-known/openid-configuration','/passkey/login','/login','/tokenized']:
    for accept in ['', 'text/html','application/json']:
        r,body=get(path,{'Accept':accept} if accept else {})
        machine=path not in ['/login','/tokenized'] or accept=='application/json'
        assert r.status==429,(path,r.status)
        assert r.headers.get_content_type()==('application/json' if machine else 'text/html'),(path,accept,r.headers)
        if machine: assert json.loads(body)['error']=='rate_limited'
        else: assert b'<html' in body
        for k,v in [('Strict-Transport-Security','max-age='),('Content-Security-Policy',"default-src 'none'"),('Retry-After','3'),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer'),('X-Frame-Options','DENY')]:
            assert v in r.headers[k],(path,k)
print('OPS02 27/27')
PY
