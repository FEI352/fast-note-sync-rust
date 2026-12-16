#!/usr/bin/env bash
# FNS Rust 切片：本地真实启动 + curl 实测。
# 产出：tests/curl-out/*.json（响应体）、rss.txt（空闲 RSS）、db_rows.txt / disk_files.txt。
# 只写 tests/ 与临时 fixture 目录，不触碰生产库。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${CURL_OUT:-$ROOT/tests/curl-out}"
FIX="${CURL_FIXTURE:-/tmp/opencode/track-c-fns-rust/curl-fixture}"
PROFILE="${PROFILE:-debug}"
PORT=18092
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/$PROFILE/fns-rust"
AUTH_KEY="curl-auth-token-key"
MACHINE_ID="curl-machine"
KEY="${AUTH_KEY}_${MACHINE_ID}"
NONCE="Aa1Bb2Cc3Dd4Ee5F"

[ -x "$BIN" ] || { echo "缺少二进制：$BIN"; exit 1; }
echo "二进制：$BIN ($(stat -c%s "$BIN") 字节)"

rm -rf "$OUT" "$FIX"
mkdir -p "$OUT" "$FIX/database"

b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# ---- 造 JWT（HS256，key = auth_token_key + "_" + machineID，与 Go 一致）----
NOW=$(date +%s)
EXP=$((NOW + 3600))
HEADER=$(printf '%s' '{"alg":"HS256","typ":"JWT"}' | b64url)
mkjwt() {
  local tid="$1"
  local p
  p=$(printf '%s' "{\"uid\":1,\"nickname\":\"\",\"tokenId\":$tid,\"nonce\":\"$NONCE\",\"exp\":$EXP,\"iat\":$NOW,\"nbf\":$NOW,\"iss\":\"fast-note-sync-service\",\"sub\":\"user-token\",\"jti\":\"1\"}" | b64url)
  local s
  s=$(printf '%s' "$HEADER.$p" | openssl dgst -sha256 -hmac "$KEY" -binary | b64url)
  printf '%s' "$HEADER.$p.$s"
}
TOKEN=$(mkjwt 1)
TOKEN_RO=$(mkjwt 2)
TOKEN_WEBGUI=$(mkjwt 3)
TOKEN_UA=$(mkjwt 4)
# 令牌不落盘（凭据只存内存变量），仅在内存中用于本次 curl 请求。

# ---- fixture：主库（令牌 1 全权，令牌 2 只读 note）----
sqlite3 "$FIX/database/db.sqlite3" <<SQL
CREATE TABLE \`user\` (\`uid\` integer PRIMARY KEY AUTOINCREMENT,\`email\` varchar(255) DEFAULT "",\`username\` text DEFAULT "",\`password\` text DEFAULT "",\`salt\` text DEFAULT "",\`token\` text DEFAULT "",\`avatar\` text DEFAULT "",\`is_deleted\` integer DEFAULT 0,\`updated_at\` datetime,\`created_at\` datetime,\`deleted_at\` datetime);
CREATE TABLE \`auth_token\` (\`id\` integer PRIMARY KEY AUTOINCREMENT,\`uid\` integer NOT NULL DEFAULT 0,\`token_string\` varchar(255) NOT NULL DEFAULT "",\`scope\` text NOT NULL DEFAULT "",\`client_type\` text NOT NULL DEFAULT "",\`bound_ip\` text NOT NULL DEFAULT "",\`user_agent\` text NOT NULL DEFAULT "",\`status\` integer NOT NULL DEFAULT 1,\`issue_type\` integer NOT NULL DEFAULT 1,\`last_used_at\` datetime,\`expired_at\` datetime,\`created_at\` datetime,\`updated_at\` datetime, \`vaults\` text NOT NULL DEFAULT "");
INSERT INTO \`user\` (uid,email,username) VALUES (1,'fixture@example.invalid','fixture');
INSERT INTO \`auth_token\` (id,uid,token_string,scope,client_type,bound_ip,user_agent,status,issue_type,vaults)
  VALUES (1,1,'$NONCE','p:rest c:* f:*','','','',1,2,'');
INSERT INTO \`auth_token\` (id,uid,token_string,scope,client_type,bound_ip,user_agent,status,issue_type,vaults)
  VALUES (2,1,'$NONCE','p:rest c:* f:note_r','','','',1,2,'');
INSERT INTO \`auth_token\` (id,uid,token_string,scope,client_type,bound_ip,user_agent,status,issue_type,vaults)
  VALUES (3,1,'$NONCE','p:rest c:webgui f:*','webgui','','',1,1,'');
INSERT INTO \`auth_token\` (id,uid,token_string,scope,client_type,bound_ip,user_agent,status,issue_type,vaults)
  VALUES (4,1,'$NONCE','p:rest c:* f:*','','','obsidian*',1,2,'');
SQL

# ---- fixture：用户分库（只建 vault，笔记由 POST 端点真实创建）----
sqlite3 "$FIX/database/db_user_1.sqlite3" <<'SQL'
CREATE TABLE `note` (`id` integer PRIMARY KEY AUTOINCREMENT,`vault_id` integer NOT NULL DEFAULT 0,`action` varchar(255) DEFAULT "",`rename` integer DEFAULT 0,`fid` integer DEFAULT 0,`path` varchar(1024) DEFAULT "",`path_hash` varchar(1024) DEFAULT "",`content` text DEFAULT "",`content_hash` text DEFAULT "",`content_last_snapshot` text NOT NULL DEFAULT "",`content_last_snapshot_hash` text NOT NULL DEFAULT "",`version` integer DEFAULT 0,`client_name` text NOT NULL DEFAULT "",`size` integer DEFAULT 0,`ctime` integer DEFAULT 0,`mtime` integer DEFAULT 0,`updated_timestamp` integer DEFAULT 0,`created_at` datetime,`updated_at` datetime,`client_type` text NOT NULL DEFAULT "",`client_version` text NOT NULL DEFAULT "");
CREATE TABLE `vault` (`id` integer PRIMARY KEY AUTOINCREMENT,`vault` varchar(255) DEFAULT "",`note_count` integer DEFAULT 0,`note_size` integer DEFAULT 0,`file_count` integer DEFAULT 0,`file_size` integer DEFAULT 0,`is_deleted` integer DEFAULT 0,`created_at` datetime,`updated_at` datetime);
INSERT INTO `vault` (id,vault,note_count,note_size,is_deleted) VALUES (1,'obsidian',0,0,0);
SQL

# ---- 启动前清理端口上的残留进程（仅限同名二进制）----
if command -v fuser >/dev/null 2>&1; then
  fuser -k "${PORT}/tcp" >/dev/null 2>&1 || true
fi
sleep 0.3

# ---- 启动 ----
FNS_DATA_DIR="$FIX" FNS_MACHINE_ID="$MACHINE_ID" FNS_AUTH_TOKEN_KEY="$AUTH_KEY" FNS_PORT="$PORT" \
  "$BIN" > "$OUT/server.log" 2>&1 &
PID=$!
echo "pid=$PID port=$PORT"
trap 'kill "$PID" 2>/dev/null || true' EXIT INT TERM

for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:$PORT/api/health" -o /dev/null 2>/dev/null; then break; fi
  sleep 0.1
done

if ! kill -0 "$PID" 2>/dev/null; then
  echo "启动失败，server.log："
  cat "$OUT/server.log"
  exit 1
fi

# ---- 空闲 RSS（静置 2s，无并发请求）----
sleep 2
{
  echo "# 空闲 RSS（启动后静置 2s）"
  grep -E 'VmRSS|VmHWM|VmSize|VmPeak' "/proc/$PID/status"
  echo "# ps"
  ps -o pid,rss,vsz,etime,cmd -p "$PID"
  echo "# 二进制大小"
  stat -c '%s 字节' "$BIN"
} | tee "$OUT/rss.txt"

req() { # name method path token [curl 额外参数...]
  local name="$1" method="$2" path="$3" tok="$4"; shift 4
  local args=(-sS -X "$method" "http://127.0.0.1:$PORT$path" -o "$OUT/$name.json" -w '%{http_code}')
  [ -n "$tok" ] && args+=(-H "Authorization: Bearer $tok")
  args+=("$@")
  local code
  code=$(curl "${args[@]}")
  echo "[$name] http=$code"
  echo "  $(head -c 500 "$OUT/$name.json")"
}

echo "=== curl 实测 ==="
req health        GET  "/api/health" "" -H "x-client: ObsidianPlugin"
req api_304       GET  "/api/nope" "" 
req note_no_token GET  "/api/note?vault=obsidian&path=Folder/Seed.md" ""
req post_note     POST "/api/note" "$TOKEN" -H "x-client: ObsidianPlugin" -H "Content-Type: application/json" \
    --data '{"vault":"obsidian","path":"Folder/Seed.md","content":"# seed\n\n正文样本。\n"}'
req note_ok       GET  "/api/note?vault=obsidian&path=Folder/Seed.md" "$TOKEN" -H "x-client: ObsidianPlugin"
req note_readonly_ok GET "/api/note?vault=obsidian&path=Folder/Seed.md" "$TOKEN_RO" -H "x-client: ObsidianPlugin"
req note_314      GET  "/api/note?vault=obsidian&path=Folder/Seed.md" "$TOKEN_WEBGUI" -H "x-client: ObsidianPlugin"
req note_313      GET  "/api/note?vault=obsidian&path=Folder/Seed.md" "$TOKEN_UA" -H "User-Agent: curl/8.5.0"
req post_315      POST "/api/note" "$TOKEN_RO" -H "Content-Type: application/json" \
    --data '{"vault":"obsidian","path":"X.md","content":"x"}'
req note_430      GET  "/api/note?vault=obsidian&path=Nope.md" "$TOKEN"
req note_305      GET  "/api/note?vault=obsidian" "$TOKEN"
req post_444      POST "/api/note" "$TOKEN" -H "Content-Type: application/json" \
    --data '{"vault":"obsidian","path":"../escape.md","content":"x"}'
req post_update   POST "/api/note" "$TOKEN" -H "Content-Type: application/json" \
    --data '{"vault":"obsidian","path":"Folder/Seed.md","content":"改后正文"}'

echo "=== 落盘校验 ==="
sqlite3 -readonly "file:$FIX/database/db_user_1.sqlite3?mode=ro" \
  "SELECT id,path,action,version,length(content) AS db_content_len,size FROM note ORDER BY id;" \
  | tee "$OUT/db_rows.txt"
echo "--- content.txt 列表 ---"
find "$FIX/vault" -name 'content.txt' | sort | while read -r f; do
  echo "$f -> $(wc -c < "$f") 字节"
done | tee "$OUT/disk_files.txt"

echo "=== 停止进程 ==="
kill "$PID" 2>/dev/null
wait "$PID" 2>/dev/null
echo "已停止"
