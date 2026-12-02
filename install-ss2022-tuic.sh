#!/usr/bin/env bash
# 一键部署 sing-box: Shadowsocks-2022 + TUIC v5 (随机端口 + 多客户端自适应订阅 + 五组分流)
# 安装 (把 URL 换成你自己的 GitHub raw 地址):
#   bash <(curl -fsSL URL)
#   DOMAIN=example.com bash <(curl -fsSL URL)        # 用 acme.sh 申请真实证书
#   SERVER_ADDR=ddns.example.com bash <(curl -fsSL URL)   # 客户端连接地址(NAT/动态IP,自签模式)
#   SS_PORT=8388 TUIC_PORT=443 bash <(curl -fsSL URL)     # 默认全部随机
#   SUB=0 bash <(curl -fsSL URL)                          # 不开订阅服务
#   SNI=example.com bash <(curl -fsSL URL)                # 自定义 TLS 站点名 (默认 addons.mozilla.org)
#   NODE_NAME=myvps NODE_FLAG=US bash <(curl -fsSL URL)     # 节点名 = 国旗 + VPS名称(默认主机名) + 协议名; 国旗默认按出口IP检测, NODE_FLAG=none 不显示
#   SERVER_DNS=cloudflare bash <(curl -fsSL URL)          # 服务端 DNS: system(默认) | google | google-udp | cloudflare
#   RULE_CDN=github bash <(curl -fsSL URL)                # 规则集源: jsdelivr(默认) | github
# 安装后管理: sbx (无参数查看全部命令)

set -euo pipefail

CONF_DIR="/etc/sing-box"
LIB="$CONF_DIR/lib.sh"

[[ $EUID -eq 0 ]] || { echo "请使用 root 运行"; exit 1; }
mkdir -p "$CONF_DIR"

# ======================================================================
# 管理库: 写入 /etc/sing-box/lib.sh，安装流程和 sbx 命令共用同一份代码
# ======================================================================
cat > "$LIB" <<'LIBEOF'
# sing-box SS-2022 + TUIC 管理库 (由安装脚本生成)
CONF_DIR="${CONF_DIR:-/etc/sing-box}"
CONF="$CONF_DIR/config.json"
INFO="$CONF_DIR/client-info.txt"
SUB_INFO="$CONF_DIR/sub-info.txt"
SUB_DIR="$CONF_DIR/sub"
STATE="$CONF_DIR/state.env"
CERT="$CONF_DIR/cert.pem"
KEY="$CONF_DIR/key.pem"
UNIT_FILE="${UNIT_FILE:-/etc/systemd/system/sing-box-sub.service}"
SBX_BIN="${SBX_BIN:-/usr/local/bin/sbx}"

red()   { echo -e "\033[31m$*\033[0m"; }
green() { echo -e "\033[32m$*\033[0m"; }
yellow(){ echo -e "\033[33m$*\033[0m"; }

# ---------- 状态持久化 ----------
STATE_VARS="SS_PORT TUIC_PORT SUB SUB_PORT SUB_TOKEN SS_METHOD SS_PASS TUIC_UUID TUIC_PASS DOMAIN SNI INSECURE SPKI_B64 DER_HEX SERVER SUB_HOST RULE_CDN SERVER_DNS NODE_FLAG NODE_NAME"
save_state() {
  local v
  : > "$STATE"; chmod 600 "$STATE"
  for v in $STATE_VARS; do printf '%s=%q\n' "$v" "${!v:-}" >> "$STATE"; done
}
load_state() {
  [[ -f "$STATE" ]] || { red "未找到安装状态，请先运行安装脚本"; return 1; }
  # shellcheck disable=SC1090
  source "$STATE"
}

# ---------- 端口 ----------
port_used() {
  local out
  out="$(ss -lntuH 2>/dev/null | awk '{print $5}')"
  grep -qE "[:.]$1\$" <<<"$out"
}
rand_port() {  # 参数: 需要避开的端口
  local p x ok
  while :; do
    p=$(shuf -i 20000-60000 -n 1); ok=1
    for x in "$@"; do [[ "$p" == "$x" ]] && ok=0; done
    if (( ok )) && ! port_used "$p"; then echo "$p"; return; fi
  done
}
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }
pick_port() {  # $1=用户值(空/random=随机)  其余=需避开的端口
  local v="${1:-}" x; shift || true
  if [[ -z "$v" || "$v" == "random" ]]; then rand_port "$@"; return; fi
  valid_port "$v" || { red "端口无效: $v" >&2; return 1; }
  for x in "$@"; do [[ "$v" == "$x" ]] && { red "端口与其他服务冲突: $v" >&2; return 1; }; done
  port_used "$v" && { red "端口已被占用: $v" >&2; return 1; }
  echo "$v"
}

# ---------- 防火墙: fw open|close tcp|udp 端口 ----------
fw() {
  local act="$1" proto="$2" port="$3"
  if command -v ufw >/dev/null && [[ "$(ufw status 2>/dev/null)" == *"Status: active"* ]]; then
    if [[ "$act" == open ]]; then ufw allow "${port}/${proto}" >/dev/null
    else ufw delete allow "${port}/${proto}" >/dev/null 2>&1 || true; fi
  elif command -v firewall-cmd >/dev/null && systemctl is-active --quiet firewalld; then
    if [[ "$act" == open ]]; then firewall-cmd --permanent --add-port="${port}/${proto}" >/dev/null
    else firewall-cmd --permanent --remove-port="${port}/${proto}" >/dev/null 2>&1 || true; fi
    firewall-cmd --reload >/dev/null 2>&1 || true
  elif command -v iptables >/dev/null; then
    if [[ "$act" == open ]]; then
      # 插到链首，避免被已有的 REJECT/DROP 规则挡在后面 (如甲骨文镜像)
      iptables -C INPUT -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null || \
        iptables -I INPUT 1 -p "$proto" --dport "$port" -j ACCEPT
    else
      while iptables -D INPUT -p "$proto" --dport "$port" -j ACCEPT 2>/dev/null; do :; done
    fi
    if command -v netfilter-persistent >/dev/null; then netfilter-persistent save >/dev/null 2>&1 || true; fi
  fi
  return 0
}

# ---------- 服务端配置 ----------
# 服务端 DNS: VPS 代替客户端解析域名时使用的上游 (客户端用 FakeIP，域名由服务端解析)
#   system = 系统解析器(默认) | google = Google DoT 8.8.8.8 | google-udp = Google 明文 | cloudflare = Cloudflare DoT
server_dns_json() {
  local srv=""
  case "${SERVER_DNS:-system}" in
    google)      srv='{ "type": "tls", "tag": "upstream", "server": "8.8.8.8" }' ;;
    google-udp)  srv='{ "type": "udp", "tag": "upstream", "server": "8.8.8.8" }' ;;
    cloudflare)  srv='{ "type": "tls", "tag": "upstream", "server": "1.1.1.1" }' ;;
    *)           srv='{ "type": "local", "tag": "upstream" }' ;;
  esac
  printf ',\n  "dns": {\n    "servers": [ %s ],\n    "strategy": "prefer_ipv4"\n  },\n  "route": { "default_domain_resolver": "upstream" }' "$srv"
}
build_server_conf() {
  local DNS_JSON
  DNS_JSON="$(server_dns_json)"
  cat > "$CONF" <<EOF
{
  "log": { "level": "warn" },
  "inbounds": [
    {
      "type": "shadowsocks",
      "tag": "ss-in",
      "listen": "::",
      "listen_port": ${SS_PORT},
      "method": "${SS_METHOD}",
      "password": "${SS_PASS}"
    },
    {
      "type": "tuic",
      "tag": "tuic-in",
      "listen": "::",
      "listen_port": ${TUIC_PORT},
      "users": [ { "uuid": "${TUIC_UUID}", "password": "${TUIC_PASS}" } ],
      "congestion_control": "bbr",
      "zero_rtt_handshake": false,
      "tls": {
        "enabled": true,
        "server_name": "${SNI}",
        "alpn": ["h3"],
        "certificate_path": "${CERT}",
        "key_path": "${KEY}"
      }
    }
  ],
  "outbounds": [ { "type": "direct", "tag": "direct" } ]${DNS_JSON}
}
EOF
}
# 校验 -> 重启 -> 失败自动回滚。修改监听端口/密码后 QUIC 监听需要重建，因此用 restart 而不是 reload
commit_server() {
  cp -f "$CONF" "$CONF.bak" 2>/dev/null || true
  build_server_conf
  if ! sing-box check -c "$CONF"; then
    [[ -f "$CONF.bak" ]] && cp -f "$CONF.bak" "$CONF"
    return 1
  fi
  systemctl restart sing-box
  sleep 2
  if ! systemctl is-active --quiet sing-box; then
    if [[ -f "$CONF.bak" ]]; then cp -f "$CONF.bak" "$CONF"; systemctl restart sing-box || true; fi
    return 1
  fi
  return 0
}

# ---------- 节点名称 / 国旗 ----------
urlenc() { python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$1"; }
flag_from_code() {  # 两位国家代码 -> 国旗 emoji
  python3 -c 'import sys;c=sys.argv[1].upper();print("".join(chr(0x1F1E6+ord(x)-65) for x in c))' "$1"
}
detect_flag() {  # 按 VPS 出口 IP 查询国家，失败则返回空
  local code="" u
  for u in https://ipinfo.io/country https://ipapi.co/country/ https://api.country.is; do
    code="$(curl -fsS --max-time 5 "$u" 2>/dev/null | tr -d '[:space:]' | sed -n 's/.*"country":"\([A-Za-z][A-Za-z]\)".*/\1/p;/^[A-Za-z][A-Za-z]$/p' | head -n1)"
    [[ "$code" =~ ^[A-Za-z]{2}$ ]] && { flag_from_code "$code"; return 0; }
  done
  return 0
}
resolve_flag() {  # auto|空=自动检测  none=不要国旗  XX=指定国家代码
  case "${1:-auto}" in
    ""|auto) detect_flag ;;
    none)    echo "" ;;
    *) if [[ "$1" =~ ^[A-Za-z]{2}$ ]]; then flag_from_code "$1"; else return 1; fi ;;
  esac
}
clean_name() { printf '%s' "$1" | tr -d '"\\$`#%&?'; }
node_names() {
  NODE_PREFIX="${NODE_FLAG:+$NODE_FLAG }${NODE_NAME:+$NODE_NAME }"
  N_SS="${NODE_PREFIX}shadowsocks"
  N_TUIC="${NODE_PREFIX}tuic"
}

# ---------- 分享链接 ----------
build_links() {
  node_names
  local E_SS E_TUIC
  E_SS="$(urlenc "$N_SS")"; E_TUIC="$(urlenc "$N_TUIC")"
  local URL_HOST="$SERVER" ui
  [[ "$SERVER" == *:* ]] && URL_HOST="[$SERVER]"
  ui="$(printf '%s:%s' "$SS_METHOD" "$SS_PASS" | base64 -w0 | tr '+/' '-_' | tr -d '=')"
  SS_LINK="ss://${ui}@${URL_HOST}:${SS_PORT}#${E_SS}"
  TUIC_LINK="tuic://${TUIC_UUID}:${TUIC_PASS}@${URL_HOST}:${TUIC_PORT}?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=${SNI}&allow_insecure=${INSECURE}#${E_TUIC}"
  # Shadowrocket(小火箭)专用: SS 用整段 base64 的传统格式; TUIC 用 peer= 指定 SNI，自签证书用 hpkp= 证书指纹固定，不用 allow_insecure
  local HPKP="" FP_COLON
  if [[ "$INSECURE" == "1" && -n "$DER_HEX" ]]; then
    FP_COLON="$(printf '%s' "$DER_HEX" | tr 'a-f' 'A-F' | sed 's/../&:/g; s/:$//')"
    HPKP="&hpkp=${FP_COLON}"
  fi
  SR_SS_LINK="ss://$(printf '%s:%s@%s:%s' "$SS_METHOD" "$SS_PASS" "$URL_HOST" "$SS_PORT" | base64 -w0)#${E_SS}"
  SR_TUIC_LINK="tuic://${TUIC_UUID}:${TUIC_PASS}@${URL_HOST}:${TUIC_PORT}?peer=${SNI}&congestion_control=bbr&udp_relay_mode=native&alpn=h3${HPKP}#${E_TUIC}"
}

# ---------- 客户端配置生成 ----------
gen_client_files() {
  node_names
  local TLS_PIN="" CLASH_FP="" CLASH_SKIP="false"
  if [[ "$INSECURE" == "1" ]]; then
    TLS_PIN=",
        \"certificate_public_key_sha256\": [\"${SPKI_B64}\"]"
    CLASH_FP="
    fingerprint: ${DER_HEX}"
  fi
  mkdir -p "$SUB_DIR"

  # 1) base64 订阅: 通用 (v2rayN / NekoBox 等) 与 小火箭专用
  printf '%s\n%s\n' "$SS_LINK" "$TUIC_LINK" | base64 -w0 > "$SUB_DIR/base64.txt"
  printf '%s\n%s\n' "$SR_SS_LINK" "$SR_TUIC_LINK" | base64 -w0 > "$SUB_DIR/shadowrocket.txt"

  # 分流列表 (内联，不依赖远程规则集，减少 iOS 内存占用与下载失败风险，可自行增删)
  local AI_DOMAINS="openai.com chatgpt.com oaistatic.com oaiusercontent.com anthropic.com claude.ai claudeusercontent.com gemini.google.com bard.google.com aistudio.google.com ai.google.dev generativelanguage.googleapis.com perplexity.ai x.ai grok.com copilot.microsoft.com"
  local YT_DOMAINS="youtube.com youtu.be ytimg.com googlevideo.com youtubei.googleapis.com ggpht.com youtube-nocookie.com"
  local TG_DOMAINS="t.me telegram.org telegram.me telegra.ph telesco.pe tdesktop.com cdn-telegram.org"
  local TG_CIDRS="91.108.4.0/22 91.108.8.0/22 91.108.12.0/22 91.108.16.0/22 91.108.20.0/22 91.108.56.0/22 149.154.160.0/20 185.76.151.0/24 2001:b28:f23d::/48 2001:b28:f23f::/48 2001:67c:4e8::/48"
  json_arr() { local o="" x; for x in "$@"; do o+="\"$x\","; done; echo "[${o%,}]"; }
  yaml_rules() { local t="$1" g="$2" e="$3" x; shift 3; for x in "$@"; do echo "  - ${t},${x},${g}${e}"; done; }
  local AI_J YT_J TG_J TGC_J
  AI_J="$(json_arr $AI_DOMAINS)"; YT_J="$(json_arr $YT_DOMAINS)"
  TG_J="$(json_arr $TG_DOMAINS)"; TGC_J="$(json_arr $TG_CIDRS)"
  local AI_Y YT_Y TG_Y TGC_Y
  AI_Y="$(yaml_rules DOMAIN-SUFFIX AI "" $AI_DOMAINS)"
  YT_Y="$(yaml_rules DOMAIN-SUFFIX YouTube "" $YT_DOMAINS)"
  TG_Y="$(yaml_rules DOMAIN-SUFFIX Telegram "" $TG_DOMAINS)"
  TGC_Y="$(yaml_rules IP-CIDR Telegram ",no-resolve" $TG_CIDRS)"

  # 2) sing-box 客户端配置 (sing-box MT / SFA / SFI / SFM, 需 sing-box 1.14+)
  #    DNS 与分流规则参考 fscarmen/client_template 的 sing-box 模板，并按 1.14 写法修正:
  #    - DNS 规则里 server:"block" 改为 action:"reject"
  #    - 移除已被弃用的 block 出站
  #    已去掉模板里的 geosite-geolocation-!cn 规则: 它只是把其余国外流量指向 final 同一出站，效果重复，且是体积最大的规则集之一
  #    规则集为远程 .srs，客户端每 24 小时自动更新；镜像源可用 `sbx set rule-cdn jsdelivr|github` 切换
  local RS_SITE RS_IP
  if [[ "${RULE_CDN:-jsdelivr}" == "github" ]]; then
    RS_SITE="https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set"
    RS_IP="https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set"
  else
    RS_SITE="https://testingcf.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set"
    RS_IP="https://testingcf.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set"
  fi
  local RULE_SETS="" t
  for t in geosite-category-ads-all geosite-cn geoip-cn geosite-openai geosite-anthropic geosite-google-gemini geosite-youtube geosite-netflix geosite-telegram; do
    local base="$RS_SITE"; [[ "$t" == geoip-* ]] && base="$RS_IP"
    RULE_SETS+="      { \"type\": \"remote\", \"tag\": \"${t}\", \"url\": \"${base}/${t}.srs\", \"update_interval\": \"24h0m0s\" },
"
  done
  RULE_SETS="${RULE_SETS%,
}"
  cat > "$SUB_DIR/sing-box.json" <<EOF
{
  "log": { "level": "warn", "timestamp": true },
  "experimental": {
    "cache_file": { "enabled": true, "store_fakeip": true, "store_dns": true },
    "clash_api": { "external_controller": "127.0.0.1:9090", "default_mode": "rule" }
  },
  "ntp": { "enabled": true, "server": "time.apple.com", "server_port": 123, "interval": "60m" },
  "http_clients": [ { "tag": "http-client-direct" } ],
  "dns": {
    "servers": [
      { "type": "tls", "tag": "google", "detour": "♻️ 自动选择", "server": "8.8.8.8" },
      { "type": "https", "tag": "local", "server": "223.5.5.5" },
      { "type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15" }
    ],
    "rules": [
      { "clash_mode": "Direct", "server": "local" },
      { "clash_mode": "Global", "server": "google" },
      { "query_type": ["AAAA"], "action": "reject" },
      { "rule_set": "geosite-cn", "server": "local" },
      { "query_type": ["A"], "server": "fakeip" }
    ],
    "strategy": "prefer_ipv4"
  },
  "inbounds": [
    {
      "type": "tun",
      "tag": "tun-in",
      "address": "172.19.0.1/30",
      "auto_route": true,
      "strict_route": true,
      "platform": { "http_proxy": { "enabled": true, "server": "127.0.0.1", "server_port": 7890 } }
    },
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890 }
  ],
  "outbounds": [
    {
      "type": "tuic",
      "tag": "${N_TUIC}",
      "server": "${SERVER}",
      "server_port": ${TUIC_PORT},
      "uuid": "${TUIC_UUID}",
      "password": "${TUIC_PASS}",
      "congestion_control": "bbr",
      "udp_relay_mode": "native",
      "zero_rtt_handshake": false,
      "heartbeat": "10s",
      "tls": {
        "enabled": true,
        "server_name": "${SNI}",
        "alpn": ["h3"]${TLS_PIN}
      }
    },
    {
      "type": "shadowsocks",
      "tag": "${N_SS}",
      "server": "${SERVER}",
      "server_port": ${SS_PORT},
      "method": "${SS_METHOD}",
      "password": "${SS_PASS}"
    },
    { "type": "urltest", "tag": "♻️ 自动选择", "outbounds": ["${N_TUIC}", "${N_SS}"], "url": "http://www.gstatic.com/generate_204", "interval": "5m0s", "tolerance": 50 },
    { "type": "selector", "tag": "🤖 AI", "outbounds": ["♻️ 自动选择", "✈️ Proxy", "${N_TUIC}", "${N_SS}"] },
    { "type": "selector", "tag": "▶️ YouTube", "outbounds": ["♻️ 自动选择", "✈️ Proxy", "${N_TUIC}", "${N_SS}"] },
    { "type": "selector", "tag": "📱 Telegram", "outbounds": ["♻️ 自动选择", "✈️ Proxy", "${N_TUIC}", "${N_SS}"] },
    { "type": "selector", "tag": "✈️ Proxy", "outbounds": ["♻️ 自动选择", "🎯 direct", "${N_TUIC}", "${N_SS}"] },
    { "type": "direct", "tag": "🎯 direct" }
  ],
  "route": {
    "default_http_client": "http-client-direct",
    "rules": [
      { "action": "sniff" },
      { "clash_mode": "Direct", "outbound": "🎯 direct" },
      { "clash_mode": "Global", "outbound": "✈️ Proxy" },
      { "protocol": "dns", "action": "hijack-dns" },
      { "rule_set": "geosite-category-ads-all", "action": "reject" },
      { "rule_set": ["geosite-cn", "geoip-cn"], "outbound": "🎯 direct" },
      { "ip_is_private": true, "outbound": "🎯 direct" },
      {
        "type": "logical",
        "mode": "or",
        "rules": [
          { "rule_set": ["geosite-openai", "geosite-anthropic", "geosite-google-gemini"] },
          { "domain_suffix": ["chatgpt.com", "claude.ai", "gateway.ai.cloudflare.com", "grok.com", "groq.com", "meta.ai", "openart.ai", "openrouter.ai", "perplexity.ai", "x.ai"] }
        ],
        "outbound": "🤖 AI"
      },
      { "rule_set": ["geosite-youtube", "geosite-netflix"], "outbound": "▶️ YouTube" },
      { "rule_set": "geosite-telegram", "outbound": "📱 Telegram" }
    ],
    "rule_set": [
${RULE_SETS}
    ],
    "final": "♻️ 自动选择",
    "auto_detect_interface": true,
    "default_domain_resolver": "local"
  }
}
EOF

  # 3) Clash / Mihomo 配置 (同样的五个分组)
  cat > "$SUB_DIR/clash.yaml" <<EOF
mixed-port: 7890
allow-lan: false
mode: rule
log-level: warning
ipv6: false
dns:
  enable: true
  ipv6: false
  nameserver: [223.5.5.5, 119.29.29.29]
proxies:
  - name: "${N_SS}"
    type: ss
    server: ${SERVER}
    port: ${SS_PORT}
    cipher: ${SS_METHOD}
    password: "${SS_PASS}"
    udp: true
  - name: "${N_TUIC}"
    type: tuic
    server: ${SERVER}
    port: ${TUIC_PORT}
    uuid: ${TUIC_UUID}
    password: ${TUIC_PASS}
    alpn: [h3]
    udp-relay-mode: native
    congestion-controller: bbr
    sni: ${SNI}
    skip-cert-verify: ${CLASH_SKIP}${CLASH_FP}
proxy-groups:
  - name: Auto
    type: url-test
    proxies: ["${N_TUIC}", "${N_SS}"]
    url: https://www.gstatic.com/generate_204
    interval: 300
  - name: Proxy
    type: select
    proxies: [Auto, "${N_TUIC}", "${N_SS}", DIRECT]
  - name: AI
    type: select
    proxies: [Proxy, Auto, "${N_TUIC}", "${N_SS}"]
  - name: YouTube
    type: select
    proxies: [Proxy, Auto, "${N_TUIC}", "${N_SS}"]
  - name: Telegram
    type: select
    proxies: [Proxy, Auto, "${N_TUIC}", "${N_SS}"]
rules:
${AI_Y}
${YT_Y}
${TG_Y}
${TGC_Y}
  - DOMAIN-SUFFIX,cn,DIRECT
  - GEOIP,LAN,DIRECT
  - GEOIP,CN,DIRECT
  - MATCH,Proxy
EOF
}

# ---------- 订阅服务 (按 User-Agent 自适应) ----------
write_sub_server() {
  cat > "$CONF_DIR/sub-server.py" <<'PYEOF'
#!/usr/bin/env python3
import hmac, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT, PORT, TOKEN = sys.argv[1], int(sys.argv[2]), sys.argv[3]
FILES = {
    "sing-box": ("sing-box.json", "application/json; charset=utf-8"),
    "clash": ("clash.yaml", "text/yaml; charset=utf-8"),
    "base64": ("base64.txt", "text/plain; charset=utf-8"),
    "shadowrocket": ("shadowrocket.txt", "text/plain; charset=utf-8"),
}
ALIAS = {"sing-box": "sing-box", "singbox": "sing-box", "sfa": "sing-box",
         "clash": "clash", "mihomo": "clash",
         "base64": "base64", "v2rayn": "base64",
         "shadowrocket": "shadowrocket", "sr": "shadowrocket", "xiaohuojian": "shadowrocket"}

def pick(ua):
    u = (ua or "").lower()
    if any(k in u for k in ("clash", "mihomo", "verge", "stash")):
        return "clash"
    if "shadowrocket" in u:
        return "shadowrocket"
    if any(k in u for k in ("sing-box", "singbox", "sfa", "sfi", "sfm")):
        return "sing-box"
    return "base64"

class H(BaseHTTPRequestHandler):
    def do_GET(self):
        parts = self.path.split("?")[0].strip("/").split("/")
        if not parts or not hmac.compare_digest(parts[0], TOKEN):
            return self.send_error(404)
        kind = parts[1].lower() if len(parts) > 1 and parts[1] else "auto"
        key = pick(self.headers.get("User-Agent")) if kind == "auto" else ALIAS.get(kind)
        if key is None:
            return self.send_error(404)
        name, ctype = FILES[key]
        try:
            data = open(f"{ROOT}/{name}", "rb").read()
        except OSError:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *a):
        pass

ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
PYEOF
}

SUB_URL_AUTO=""; SUB_URL_SB=""; SUB_URL_SR=""; SUB_URL_CLASH=""; SUB_URL_B64=""
sub_service_apply() {
  SUB_URL_AUTO=""; SUB_URL_SB=""; SUB_URL_SR=""; SUB_URL_CLASH=""; SUB_URL_B64=""
  if [[ "$SUB" == "1" ]]; then
    write_sub_server
    cat > "$UNIT_FILE" <<EOF
[Unit]
Description=sing-box subscription server
After=network.target

[Service]
ExecStart=/usr/bin/python3 ${CONF_DIR}/sub-server.py ${SUB_DIR} ${SUB_PORT} ${SUB_TOKEN}
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable sing-box-sub >/dev/null 2>&1
    systemctl restart sing-box-sub
    local B="http://${SUB_HOST}:${SUB_PORT}/${SUB_TOKEN}"
    SUB_URL_AUTO="$B/auto"; SUB_URL_SB="$B/sing-box"; SUB_URL_SR="$B/shadowrocket"; SUB_URL_CLASH="$B/clash"; SUB_URL_B64="$B/base64"
  else
    systemctl disable --now sing-box-sub >/dev/null 2>&1 || true
    rm -f "$UNIT_FILE"
    systemctl daemon-reload
  fi
}

# ---------- 信息输出 ----------
write_info() {
  cat > "$SUB_INFO" <<EOF
===== 订阅 =====
sing-box MT / SFA / SFI / SFM : ${SUB_URL_SB:-未启用 (sbx sub on 开启)}
Shadowrocket (小火箭)          : ${SUB_URL_SR:-未启用}
自适应(按客户端自动识别)       : ${SUB_URL_AUTO:-未启用}
Clash / Mihomo (次要)          : ${SUB_URL_CLASH:-未启用}
v2rayN 等通用 base64 (次要)    : ${SUB_URL_B64:-未启用}
配置文件目录: ${SUB_DIR}  (sing-box.json / shadowrocket.txt / clash.yaml / base64.txt)
EOF
  cat > "$INFO" <<EOF
===== Shadowsocks-2022 =====
地址: ${SERVER}
端口: ${SS_PORT} (TCP+UDP)
加密: ${SS_METHOD}
密码: ${SS_PASS}
链接: ${SS_LINK}

===== TUIC v5 =====
地址: ${SERVER}
端口: ${TUIC_PORT} (UDP)
UUID: ${TUIC_UUID}
密码: ${TUIC_PASS}
ALPN: h3
拥塞控制: bbr
SNI: ${SNI}
证书: $([[ "$INSECURE" == "1" ]] && echo "自签 (sing-box 用公钥SHA256: ${SPKI_B64} ; Clash 用证书指纹: ${DER_HEX})" || echo "受信任证书 (acme.sh)")
链接: ${TUIC_LINK}
小火箭专用链接(SS): ${SR_SS_LINK}
小火箭专用链接(TUIC): ${SR_TUIC_LINK}

节点名称: ${N_SS} / ${N_TUIC}
服务端 DNS: ${SERVER_DNS:-system}

$(cat "$SUB_INFO")
EOF
  chmod 600 "$INFO" "$SUB_INFO"
}

# 重新生成所有派生内容 (链接、客户端配置、订阅服务、信息、状态)
regen_all() {
  build_links
  gen_client_files
  sub_service_apply
  write_info
  save_state
}

# ======================================================================
# sbx 命令
# ======================================================================
sbx_usage() {
  cat <<EOF
用法: sbx <命令>
  info                       查看节点信息、分享链接
  sub [on|off]               查看订阅地址 / 开启或关闭订阅服务
  set ss-port [端口|random]   修改 SS-2022 端口
  set tuic-port [端口|random] 修改 TUIC 端口
  set sub-port [端口|random]  修改订阅端口
  set addr <IP或域名>         修改客户端连接地址 (NAT/动态IP可填 DDNS 域名)
  set name <名称|none>        VPS 名称 (节点名 = 国旗 + 名称 + 协议名，如 "🇺🇸 myvps tuic")
  set flag auto|none|国家代码  节点国旗 (auto=按 VPS 出口 IP 检测，如 sbx set flag US)
  set dns system|google|google-udp|cloudflare  服务端解析域名用的 DNS (默认 system，即系统解析器)
  set rule-cdn jsdelivr|github  切换 sing-box 规则集下载源 (国内默认 jsdelivr 镜像)
  reset ss-pass              重置 SS-2022 密钥
  reset tuic                 重置 TUIC 的 UUID 和密码
  reset token                重置订阅路径 token
  restart | log | uninstall
修改后会自动校验配置、重启服务、更新防火墙，并重新生成订阅(客户端需更新订阅)。
EOF
}

sbx_set() {
  load_state || return 1
  local what="${1:-}" val="${2:-}" old new
  case "$what" in
    ss-port)
      [[ -n "$val" && "$val" == "$SS_PORT" ]] && { yellow "端口未变化"; return 0; }
      new="$(pick_port "$val" "$TUIC_PORT" "$SUB_PORT")" || return 1
      old="$SS_PORT"; SS_PORT="$new"
      fw open tcp "$new"; fw open udp "$new"
      if ! commit_server; then
        SS_PORT="$old"; fw close tcp "$new"; fw close udp "$new"; red "修改失败，已回滚"; return 1
      fi
      fw close tcp "$old"; fw close udp "$old" ;;
    tuic-port)
      [[ -n "$val" && "$val" == "$TUIC_PORT" ]] && { yellow "端口未变化"; return 0; }
      new="$(pick_port "$val" "$SS_PORT" "$SUB_PORT")" || return 1
      old="$TUIC_PORT"; TUIC_PORT="$new"
      fw open udp "$new"
      if ! commit_server; then
        TUIC_PORT="$old"; fw close udp "$new"; red "修改失败，已回滚"; return 1
      fi
      fw close udp "$old" ;;
    sub-port)
      [[ -n "$val" && "$val" == "$SUB_PORT" ]] && { yellow "端口未变化"; return 0; }
      new="$(pick_port "$val" "$SS_PORT" "$TUIC_PORT")" || return 1
      old="$SUB_PORT"; SUB_PORT="$new"
      if [[ "$SUB" == "1" ]]; then fw open tcp "$new"; fw close tcp "$old"; fi ;;
    name)
      NODE_NAME="$(clean_name "$val")"
      [[ "$val" == "none" ]] && NODE_NAME="" ;;
    flag)
      local fl
      fl="$(resolve_flag "${val:-auto}")" || { red "用法: sbx set flag auto|none|国家代码(如 US、JP、HK)"; return 1; }
      NODE_FLAG="$fl" ;;
    dns)
      case "$val" in google|google-udp|cloudflare|system) ;; *) red "可选值: google | google-udp | cloudflare | system"; return 1 ;; esac
      [[ "$val" == "${SERVER_DNS:-system}" ]] && { yellow "DNS 未变化"; return 0; }
      old="${SERVER_DNS:-system}"; SERVER_DNS="$val"
      if ! commit_server; then SERVER_DNS="$old"; red "修改失败，已回滚"; return 1; fi ;;
    rule-cdn)
      [[ "$val" == "jsdelivr" || "$val" == "github" ]] || { red "可选值: jsdelivr | github"; return 1; }
      RULE_CDN="$val" ;;
    addr)
      [[ "$val" =~ ^[A-Za-z0-9._:-]+$ ]] || { red "地址无效，请填写 IP 或域名"; return 1; }
      SERVER="$val"; SUB_HOST="$val"; [[ "$val" == *:* ]] && SUB_HOST="[$val]" ;;
    *) sbx_usage; return 1 ;;
  esac
  regen_all
  green "已修改并更新订阅"
  cat "$INFO"
}

sbx_reset() {
  load_state || return 1
  case "${1:-}" in
    ss-pass)
      local oldp="$SS_PASS"; SS_PASS="$(openssl rand -base64 16)"
      commit_server || { SS_PASS="$oldp"; red "修改失败，已回滚"; return 1; } ;;
    tuic)
      local ou="$TUIC_UUID" op="$TUIC_PASS"
      TUIC_UUID="$(cat /proc/sys/kernel/random/uuid)"; TUIC_PASS="$TUIC_UUID"
      commit_server || { TUIC_UUID="$ou"; TUIC_PASS="$op"; red "修改失败，已回滚"; return 1; } ;;
    token)
      SUB_TOKEN="$(openssl rand -hex 12)" ;;
    *) sbx_usage; return 1 ;;
  esac
  regen_all
  green "已重置并更新订阅"
  cat "$INFO"
}

sbx_sub() {
  load_state || return 1
  case "${1:-}" in
    "") cat "$SUB_INFO" 2>/dev/null || echo "未找到订阅信息"; return 0 ;;
    on)
      [[ "$SUB" == "1" ]] && { yellow "订阅已开启"; cat "$SUB_INFO"; return 0; }
      if port_used "$SUB_PORT" || [[ "$SUB_PORT" == "$SS_PORT" || "$SUB_PORT" == "$TUIC_PORT" ]]; then
        SUB_PORT="$(rand_port "$SS_PORT" "$TUIC_PORT")"
      fi
      SUB=1; fw open tcp "$SUB_PORT" ;;
    off)
      [[ "$SUB" == "1" ]] || { yellow "订阅已关闭"; return 0; }
      fw close tcp "$SUB_PORT"; SUB=0 ;;
    *) sbx_usage; return 1 ;;
  esac
  sub_service_apply; write_info; save_state
  green "完成"
  cat "$SUB_INFO"
  [[ "$SUB" == "1" ]] && yellow "云厂商安全组需放行 TCP ${SUB_PORT}" || true
}

do_uninstall() {
  if [[ -f "$STATE" ]]; then
    ( source "$STATE"
      fw close tcp "$SS_PORT"; fw close udp "$SS_PORT"; fw close udp "$TUIC_PORT"
      if [[ "$SUB" == "1" ]]; then fw close tcp "$SUB_PORT"; fi ) || true
  fi
  systemctl disable --now sing-box 2>/dev/null || true
  systemctl disable --now sing-box-sub 2>/dev/null || true
  rm -f "$UNIT_FILE"
  systemctl daemon-reload 2>/dev/null || true
  if command -v apt-get >/dev/null; then apt-get purge -y sing-box 2>/dev/null || true
  elif command -v dnf >/dev/null; then dnf remove -y sing-box 2>/dev/null || true
  elif command -v yum >/dev/null; then yum remove -y sing-box 2>/dev/null || true
  fi
  rm -rf "$CONF_DIR" "$SBX_BIN"
  green "已卸载"
}

sbx_main() {
  local cmd="${1:-}"; shift || true
  case "$cmd" in
    info)      cat "$INFO" 2>/dev/null || red "未找到配置信息" ;;
    sub)       sbx_sub "$@" ;;
    set)       sbx_set "$@" ;;
    reset)     sbx_reset "$@" ;;
    restart)   systemctl restart sing-box; systemctl restart sing-box-sub 2>/dev/null || true; echo "已重启" ;;
    log)       journalctl -u sing-box -e --no-pager ;;
    uninstall) do_uninstall ;;
    *)         sbx_usage ;;
  esac
}
LIBEOF

# shellcheck disable=SC1090
source "$LIB"

case "${1:-}" in
  uninstall|info|sub) sbx_main "$@"; exit 0 ;;
esac

# ======================================================================
# 安装流程
# ======================================================================
# ---------- 依赖 ----------
if command -v apt-get >/dev/null; then
  apt-get update -y && apt-get install -y curl openssl ca-certificates socat cron python3 iproute2
elif command -v dnf >/dev/null; then
  dnf install -y curl openssl ca-certificates socat cronie python3 iproute
elif command -v yum >/dev/null; then
  yum install -y curl openssl ca-certificates socat cronie python3 iproute
else
  red "不支持的系统，请使用 Debian/Ubuntu/CentOS/RHEL 系"; exit 1
fi

# ---------- 安装 sing-box (官方脚本) ----------
if ! command -v sing-box >/dev/null; then
  yellow "安装 sing-box ..."
  curl -fsSL https://sing-box.app/install.sh | sh
fi
command -v sing-box >/dev/null || { red "sing-box 安装失败"; exit 1; }

# ---------- 重装: 先停服务并清理旧防火墙端口 ----------
systemctl stop sing-box 2>/dev/null || true
systemctl stop sing-box-sub 2>/dev/null || true
if [[ -f "$STATE" ]]; then
  ( source "$STATE"
    fw close tcp "$SS_PORT"; fw close udp "$SS_PORT"; fw close udp "$TUIC_PORT"
    if [[ "$SUB" == "1" ]]; then fw close tcp "$SUB_PORT"; fi ) || true
fi

# ---------- 参数 ----------
SS_PORT="${SS_PORT:-}"; TUIC_PORT="${TUIC_PORT:-}"; SUB_PORT="${SUB_PORT:-}"
[[ -n "$SS_PORT" ]] || SS_PORT="$(rand_port)"
[[ -n "$TUIC_PORT" ]] || TUIC_PORT="$(rand_port "$SS_PORT")"
[[ -n "$SUB_PORT" ]] || SUB_PORT="$(rand_port "$SS_PORT" "$TUIC_PORT")"
SUB="${SUB:-1}"
RULE_CDN="${RULE_CDN:-jsdelivr}"
SERVER_DNS="${SERVER_DNS:-system}"
# VPS 名称: 未指定时用主机名，主机名为空则用 Sing-Box；NODE_NAME= (显式留空) 表示不加 VPS 名称
if [[ -z "${NODE_NAME+x}" ]]; then
  NODE_NAME="$(hostname 2>/dev/null || true)"
  [[ -n "$NODE_NAME" ]] || NODE_NAME="Sing-Box"
fi
NODE_NAME="$(clean_name "$NODE_NAME")"
NODE_FLAG="$(resolve_flag "${NODE_FLAG:-auto}")" || { yellow "NODE_FLAG 无效，改为自动检测"; NODE_FLAG="$(detect_flag)"; }
DOMAIN="${DOMAIN:-}"
SS_METHOD="2022-blake3-aes-128-gcm"
SS_PASS="$(openssl rand -base64 16)"
TUIC_UUID="$(cat /proc/sys/kernel/random/uuid)"
TUIC_PASS="$TUIC_UUID"   # 密码与 UUID 相同: 兼容不同客户端对 uuid:password 顺序的差异
SUB_TOKEN="$(openssl rand -hex 12)"

for p in "$SS_PORT" "$TUIC_PORT"; do
  if port_used "$p"; then red "端口 $p 已被占用，请换一个端口或使用随机端口"; exit 1; fi
done
if [[ "$SS_PORT" == "$TUIC_PORT" ]]; then red "SS 与 TUIC 端口不能相同"; exit 1; fi

# ---------- 证书 ----------
INSECURE=0
SNI="${SNI:-addons.mozilla.org}"
SPKI_B64=""
DER_HEX=""
if [[ -n "$DOMAIN" ]]; then
  yellow "使用 acme.sh 为 $DOMAIN 申请证书 (需 80 端口空闲且域名已解析到本机)..."
  curl -fsSL https://get.acme.sh | sh -s email="admin@${DOMAIN}"
  fw open tcp 80
  ~/.acme.sh/acme.sh --set-default-ca --server letsencrypt
  ~/.acme.sh/acme.sh --issue -d "$DOMAIN" --standalone --keylength ec-256
  ~/.acme.sh/acme.sh --install-cert -d "$DOMAIN" --ecc \
    --fullchain-file "$CERT" --key-file "$KEY" \
    --reloadcmd "systemctl restart sing-box"
  SNI="$DOMAIN"
else
  yellow "未指定域名，生成自签证书 (证书带 SAN，客户端使用指纹/公钥固定校验)"
  openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$KEY" -out "$CERT" -days 3650 -subj "/CN=${SNI}" \
    -addext "subjectAltName=DNS:${SNI}" >/dev/null 2>&1
  INSECURE=1
  # sing-box: SPKI(SHA-256, base64); Clash/Mihomo: 证书DER(SHA-256, hex)
  SPKI_B64="$(openssl x509 -in "$CERT" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl enc -base64)"
  DER_HEX="$(openssl x509 -in "$CERT" -outform der | openssl dgst -sha256 | awk '{print $NF}')"
fi
chmod 600 "$KEY"

# ---------- BBR ----------
CC="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)"
if [[ "$CC" != "bbr" ]]; then
  grep -q "default_qdisc=fq" /etc/sysctl.conf || echo "net.core.default_qdisc=fq" >> /etc/sysctl.conf
  grep -q "tcp_congestion_control=bbr" /etc/sysctl.conf || echo "net.ipv4.tcp_congestion_control=bbr" >> /etc/sysctl.conf
  sysctl -p >/dev/null 2>&1 || true
fi

# ---------- 防火墙 ----------
fw open tcp "$SS_PORT"; fw open udp "$SS_PORT"; fw open udp "$TUIC_PORT"
if [[ "$SUB" == "1" ]]; then fw open tcp "$SUB_PORT"; fi

# ---------- 服务端: 校验并启动 ----------
systemctl enable sing-box >/dev/null 2>&1
commit_server || { red "启动失败，查看日志: journalctl -u sing-box -e"; exit 1; }

# ---------- 服务器地址 ----------
IP="$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || curl -4 -fsS --max-time 8 https://ip.sb 2>/dev/null || curl -6 -fsS --max-time 8 https://api64.ipify.org 2>/dev/null || true)"
[[ -n "$IP" ]] || IP="你的服务器IP"
if [[ -n "$DOMAIN" ]]; then SERVER="$DOMAIN"
elif [[ -n "${SERVER_ADDR:-}" ]]; then SERVER="$SERVER_ADDR"
else SERVER="$IP"; fi
SUB_HOST="$SERVER"; [[ "$SUB_HOST" == *:* ]] && SUB_HOST="[$SUB_HOST]"
if [[ -z "${SERVER_ADDR:-}" && -z "$DOMAIN" ]]; then
  SUB_HOST="$IP"; [[ "$SUB_HOST" == *:* ]] && SUB_HOST="[$SUB_HOST]"
fi

# ---------- 生成链接/客户端配置/订阅/信息/状态 ----------
regen_all

# ---------- 管理命令 sbx ----------
cat > "$SBX_BIN" <<'EOF2'
#!/usr/bin/env bash
[[ $EUID -eq 0 ]] || { echo "请使用 root 运行"; exit 1; }
source /etc/sing-box/lib.sh || exit 1
sbx_main "$@"
EOF2
chmod +x "$SBX_BIN"

green "部署完成！"
cat "$INFO"
echo
yellow "云厂商安全组需放行: TCP+UDP ${SS_PORT}、UDP ${TUIC_PORT}$([[ "$SUB" == "1" ]] && echo "、TCP ${SUB_PORT}(订阅)")"
yellow "管理命令: sbx (查看全部)  常用: sbx info | sbx sub | sbx set ss-port random | sbx reset tuic"
