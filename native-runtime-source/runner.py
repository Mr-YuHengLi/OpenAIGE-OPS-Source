"""Fixed entrypoints inside one read-only, private-network service per immutable release."""
from pathlib import Path
import os, re, signal, subprocess, sys, time

args=sys.argv[1:]
if len(args) not in (2,3):raise SystemExit(64)
kind,rev=args[:2]
node_profiles={
 '22.24.0':'/engine/node-versions/22.24.0/node',
 '26.15.0':'/engine/node-versions/26.15.0/node',
}
node_binary='/engine/node'
if len(args)==3:
    if kind!='node' or args[2] not in node_profiles:raise SystemExit(64)
    node_binary=node_profiles[args[2]]
if os.getuid()==0 or not re.fullmatch('[0-9a-f]{24}',rev) or kind not in ('node','python','php'):
    raise SystemExit(64)
run=Path('/run/oa-'+rev)
os.chdir('/app')
os.umask(0o007)
socket=run/'http.sock'
socket.unlink(missing_ok=True)
env=dict(PATH='/usr/bin:/engine',LANG='C.UTF-8',TZ='Asia/Shanghai',HOME='/tmp',PORT='3000',
         HOST='127.0.0.1',NODE_ENV='production',PYTHONDONTWRITEBYTECODE='1',PYTHONUNBUFFERED='1')
if kind=='node':
    app=[node_binary,'--max-old-space-size=120','/app/server.js']
elif kind=='python':
    env['PYTHONPATH']='/engine/usr/lib/python3/dist-packages'
    app=['/usr/bin/python3','-B','-m','gunicorn','--bind','127.0.0.1:3000','--workers','1',
         '--threads','2','--timeout','30','--config','/tmp/gunicorn.py','--worker-tmp-dir','/tmp','app:application']
    Path('/tmp/gunicorn.py').write_text('')
else:
    Path('/tmp/fpm.conf').write_text("""[global]
daemonize = no
error_log = /run/oa-""" +rev+ """/worker.log
[app]
listen = 127.0.0.1:9000
pm = ondemand
pm.max_children = 3
pm.process_idle_timeout = 30
request_terminate_timeout = 30s
catch_workers_output = yes
clear_env = yes
security.limit_extensions = .php
""")
    ini="""expose_php=Off
display_errors=Off
log_errors=On
cgi.fix_pathinfo=0
session.save_path=/tmp
max_execution_time=25
memory_limit=64M
post_max_size=10M
upload_max_filesize=8M
date.timezone=Asia/Shanghai
extension_dir=/engine/usr/lib/php/20230831
"""
    for ext in ('ctype','fileinfo','iconv','tokenizer','pdo','sqlite3','pdo_sqlite','mysqlnd','mysqli','pdo_mysql'):
        ini+='extension='+ext+'.so\n'
    Path('/tmp/php.ini').write_text(ini)
    app=['/engine/usr/sbin/php-fpm8.3','-F','-y','/tmp/fpm.conf','-c','/tmp/php.ini']

# Accept only a single PHP front controller, not arbitrary script names or configuration files.
route=r"""
    root /app;
    location ~* \.(css|js|png|jpe?g|webp|gif|svg|ico|woff2?|avif|html?)$ { try_files $uri =404; }
    location / {
      fastcgi_pass 127.0.0.1:9000;
      fastcgi_param SCRIPT_FILENAME /app/index.php;
      fastcgi_param DOCUMENT_ROOT /app;
      fastcgi_param SCRIPT_NAME /index.php;
      fastcgi_param REQUEST_URI $request_uri;
      fastcgi_param QUERY_STRING $query_string;
      fastcgi_param REQUEST_METHOD $request_method;
      fastcgi_param CONTENT_TYPE $content_type;
      fastcgi_param CONTENT_LENGTH $content_length;
      fastcgi_param SERVER_NAME $host;
      fastcgi_param SERVER_PROTOCOL $server_protocol;
      fastcgi_param REMOTE_ADDR $remote_addr;
      fastcgi_param REDIRECT_STATUS 200;
      fastcgi_param HTTP_PROXY "";
    }
""" if kind=='php' else """
    location / {
      proxy_pass http://127.0.0.1:3000;
      proxy_http_version 1.1;
      proxy_set_header Host $host;
      proxy_set_header Upgrade $http_upgrade;
      proxy_set_header Connection $connection_upgrade;
      proxy_buffering off;
    }
"""
cfg=r"""
daemon off;
worker_processes 1;
error_log stderr warn;
pid /tmp/web.pid;
events { worker_connections 256; }
http {
  client_body_temp_path /tmp/client;
  proxy_temp_path /tmp/proxy;
  fastcgi_temp_path /tmp/fastcgi;
  uwsgi_temp_path /tmp/uwsgi;
  scgi_temp_path /tmp/scgi;
  types { text/css css; text/javascript js; text/html html htm; image/jpeg jpg jpeg; image/png png; image/webp webp; image/svg+xml svg; image/gif gif; image/avif avif; font/woff woff; font/woff2 woff2; image/x-icon ico; }
  default_type application/octet-stream;
  access_log off;
  server_tokens off;
  client_max_body_size 10m;
  map $http_upgrade $connection_upgrade { default upgrade; '' close; }
  server {
    listen unix:SOCK;
    location ~ (^|/)\. { return 404; }
    ROUTE
  }
}
"""
Path('/tmp/nginx.conf').write_text(cfg.replace('SOCK',str(socket)).replace('ROUTE',route))
children=[]
def stop(*_):
    raise SystemExit(0)
signal.signal(signal.SIGTERM,stop)
try:
    # No shell, package installation, or caller-controlled launch arguments.
    children.append(subprocess.Popen(app,env=env))
    children.append(subprocess.Popen(['/engine/usr/sbin/nginx','-e','stderr','-p','/tmp','-c','/tmp/nginx.conf'],env=env))
    while all(p.poll() is None for p in children):
        time.sleep(.5)
    sys.exit(1)
finally:
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
    for p in children:
        if p.poll() is None: p.terminate()
    for p in children:
        try: p.wait(2)
        except subprocess.TimeoutExpired: p.kill()
