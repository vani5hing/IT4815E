#!/usr/bin/env bash
# Tự kiểm tra lab trên máy SIEM sau khi setup.sh chạy xong. Không cần agent, không cần tấn công.
#
# Script kiểm tra bằng chính cụm Wazuh đang chạy:
#   A. ba container và các tiến trình của manager;
#   B. cấu hình của lab đã được nạp vào manager;
#   C. rule và decoder tuỳ chỉnh khớp đúng dòng log mẫu (qua công cụ wazuh-logtest);
#   D. mật khẩu mặc định của bản Docker không còn dùng được;
#   E. một dòng syslog thử đi hết đường: manager -> archives -> cảnh báo -> chỉ mục trên indexer;
#   F. agent đã kết nối và chính sách lưu giữ đã tạo (chỉ để biết, không tính là lỗi).
#
# Cách dùng (trên máy ảo SIEM):
#   sudo bash smoke-test.sh
#
# Kết quả in ra màn hình và lưu vào evidence/smoke-test-<ngày-giờ>.txt. Mã thoát khác 0 nếu có mục [LOI].

set -uo pipefail
export LC_ALL=C

SELF="$(readlink -f "$0")"
cd "$(dirname "$SELF")" || exit 1

# Chạy lại chính script này với đầu ra đi qua tee, để vừa in ra màn hình vừa lưu thành tệp báo cáo.
if [ -z "${SMOKE_REPORT:-}" ]; then
  mkdir -p evidence
  SMOKE_REPORT="evidence/smoke-test-$(date +%Y%m%d-%H%M%S).txt"
  SMOKE_REPORT="$SMOKE_REPORT" bash "$SELF" "$@" 2>&1 | tee "$SMOKE_REPORT"
  exit "${PIPESTATUS[0]}"
fi

if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

INDEXER_URL="${INDEXER_URL:-https://localhost:9200}"
API_URL="${API_URL:-https://localhost:55000}"
INDEXER_PASSWORD="${INDEXER_PASSWORD:-SecretPassword}"
API_PASSWORD="${API_PASSWORD:-MyS3cr37P450r.*-}"
LAB_CREDENTIALS="${LAB_CREDENTIALS:-default}"

passed=0
failed=0
noted=0

section() { printf '\n%s\n' "$1"; }
ok()      { printf '  [DAT]   %s\n' "$1"; passed=$((passed + 1)); }
bad()     { printf '  [LOI]   %s\n' "$1"; [ -z "${2:-}" ] || printf '          -> %s\n' "$2"; failed=$((failed + 1)); }
note()    { printf '  [LUU Y] %s\n' "$1"; [ -z "${2:-}" ] || printf '          -> %s\n' "$2"; noted=$((noted + 1)); }

mgr()       { docker compose exec -T wazuh.manager "$@"; }
mgr_has()   { mgr grep -qF -- "$1" "$2" 2>/dev/null; }                 # mgr_has <chuỗi> <tệp trong container>
http_code() { curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "$@" || true; }
check()     { if "${@:3}"; then ok "$1"; else bad "Khong dat: $1" "$2"; fi; }   # check <mô tả> <gợi ý khi lỗi> <lệnh...>

echo "Tu kiem tra lab Wazuh - $(date '+%Y-%m-%d %H:%M:%S %Z')"

# --- A. Container và tiến trình ----------------------------------------------------------------
section "A. Container va tien trinh"
running="$(docker compose ps --status running --services 2>/dev/null || true)"
for service in wazuh.manager wazuh.indexer wazuh.dashboard; do
  if printf '%s\n' "$running" | grep -qxF "$service"; then
    ok "Container ${service} dang chay"
  else
    bad "Container ${service} khong chay" "docker compose logs --tail=50 ${service}"
  fi
done

status="$(mgr /var/ossec/bin/wazuh-control status 2>&1 || true)"
for daemon in wazuh-analysisd wazuh-remoted wazuh-authd wazuh-db; do
  if printf '%s\n' "$status" | grep -q "^${daemon} is running"; then
    ok "Tien trinh ${daemon} dang chay"
  else
    bad "Tien trinh ${daemon} khong chay" "docker compose exec wazuh.manager tail -n 30 /var/ossec/logs/ossec.log"
  fi
done

# --- B. Cấu hình của lab đã được nạp -----------------------------------------------------------
section "B. Cau hinh cua lab trong manager"
CONF=/var/ossec/etc/ossec.conf
REAPPLY="chay: sudo bash apply-config.sh"
check "LAB 1: luu moi su kien (logall_json = yes)"          "$REAPPLY" mgr_has '<logall_json>yes</logall_json>' "$CONF"
check "LAB 2: cong nhan syslog da khai bao"                  "$REAPPLY" mgr_has '<connection>syslog</connection>' "$CONF"
check "LAB 4: active response firewall-drop cho brute force" "$REAPPLY" mgr_has '<rules_id>5763,5712,100100</rules_id>' "$CONF"
check "LAB 5: dang ky agent phai co mat khau (use_password)" "$REAPPLY" mgr_has '<use_password>yes</use_password>' "$CONF"
check "LAB 6: active response disable-account"               "$REAPPLY" mgr_has '<command>disable-account</command>' "$CONF"
check "Tep mat khau dang ky agent (authd.pass) da co"        "kiem tra bien WAZUH_ENROLLMENT_PASSWORD trong .env roi chay: docker compose up -d" \
      mgr sh -c 'test -s /var/ossec/etc/authd.pass'
check "Rule tuy chinh da duoc chep vao manager"              "$REAPPLY" mgr_has 'id="100100"' /var/ossec/etc/rules/local_rules.xml
check "Decoder tuy chinh da duoc chep vao manager"           "$REAPPLY" mgr_has 'name="lab-app"' /var/ossec/etc/decoders/local_decoder.xml
check "Filebeat da bat chi muc hoa archives"                 "xem dong [lab] trong: docker compose logs wazuh.manager" \
      mgr sh -c "grep -A1 'archives:' /etc/filebeat/filebeat.yml | grep -q 'enabled: true'"

if mgr /var/ossec/bin/verify-agent-conf >/dev/null 2>&1; then
  ok "Cau hinh tap trung agent.conf hop le (verify-agent-conf)"
else
  note "verify-agent-conf khong xac nhan duoc agent.conf" "chay tay: docker compose exec wazuh.manager /var/ossec/bin/verify-agent-conf"
fi

# --- C. Rule và decoder --------------------------------------------------------------------------
section "C. Rule va decoder (wazuh-logtest, khong sinh canh bao that)"
logtest() { # logtest <dòng log> <số lần lặp>: đưa cùng một dòng log vào một phiên wazuh-logtest
  local line="$1" times="$2"
  for _ in $(seq 1 "$times"); do printf '%s\n' "$line"; done \
    | docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-logtest 2>&1
}
expect() { # expect <kết quả logtest> <dòng phải có> <mô tả>: so khớp nguyên dòng, bỏ khoảng trắng hai đầu
  if printf '%s\n' "$1" | tr -d '\r' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | grep -qxF -- "$2"; then
    ok "$3"
  else
    bad "Khong dat: $3" "khong thay dong \"$2\" trong ket qua wazuh-logtest; chay tay de xem: docker compose exec wazuh.manager /var/ossec/bin/wazuh-logtest"
  fi
}

ssh_line='Dec 14 10:00:00 victim sshd[1234]: Failed password for labuser from 192.168.56.1 port 50000 ssh2'
ssh_out="$(logtest "$ssh_line" 5 || true)"
expect "$ssh_out" "srcip: '192.168.56.1'" "Decoder sshd tach duoc IP nguon"
expect "$ssh_out" "id: '5760'"            "Rule goc 5760 khop mot lan sai mat khau SSH"
expect "$ssh_out" "id: '100100'"          "Rule 100100 cua lab khop o lan sai thu 5"

app_line='Dec 14 10:00:00 victim lab-app[1]: LOGIN_FAILED user=alice src=192.168.56.1'
app_out="$(logtest "$app_line" 1 || true)"
expect "$app_out" "name: 'lab-app'"       "Decoder lab-app nhan dien dong log ung dung"
expect "$app_out" "dstuser: 'alice'"      "Decoder lab-app tach duoc ten tai khoan"
expect "$app_out" "id: '100301'"          "Rule 100301 cua lab khop dong LOGIN_FAILED"

# --- D. Mật khẩu ----------------------------------------------------------------------------------
section "D. Mat khau"
auth_url="${API_URL}/security/user/authenticate"
code="$(http_code -u "admin:${INDEXER_PASSWORD}" "${INDEXER_URL}/")"
if [ "$code" = 200 ]; then ok "Indexer nhan mat khau admin trong .env"; else bad "Indexer khong nhan mat khau admin trong .env (HTTP ${code})" "docker compose logs --tail=50 wazuh.indexer"; fi
code="$(http_code -u "wazuh-wui:${API_PASSWORD}" -X POST "$auth_url")"
if [ "$code" = 200 ]; then ok "Wazuh API nhan mat khau wazuh-wui trong .env"; else bad "Wazuh API khong nhan mat khau wazuh-wui trong .env (HTTP ${code})" "docker compose logs --tail=50 wazuh.manager"; fi

if [ "$LAB_CREDENTIALS" = generated ]; then
  rejected() { # rejected <mô tả> <tham số curl...>: mật khẩu mặc định phải bị từ chối (HTTP 401)
    local what="$1" got
    shift
    got="$(http_code "$@")"
    if [ "$got" = 401 ]; then ok "${what}: bi tu choi (HTTP 401)"; else bad "${what}: KHONG bi tu choi (HTTP ${got})" "mat khau mac dinh van con hieu luc"; fi
  }
  rejected "Indexer, admin voi mat khau mac dinh"         -u 'admin:SecretPassword' "${INDEXER_URL}/"
  rejected "Indexer, kibanaserver voi mat khau mac dinh"  -u 'kibanaserver:kibanaserver' "${INDEXER_URL}/"
  rejected "Indexer, tai khoan mau readall"               -u 'readall:readall' "${INDEXER_URL}/"
  rejected "Wazuh API, wazuh-wui voi mat khau mac dinh"   -u 'wazuh-wui:MyS3cr37P450r.*-' -X POST "$auth_url"
  rejected "Wazuh API, wazuh voi mat khau mac dinh"       -u 'wazuh:wazuh' -X POST "$auth_url"
else
  note "Lab dang dung mat khau mac dinh cua ban Docker (LAB_CREDENTIALS=${LAB_CREDENTIALS})" \
       "de dung mat khau rieng: docker compose down -v, xoa tep .env, chay lai setup.sh"
fi

# --- E. Đường thu log đầu-cuối --------------------------------------------------------------------
section "E. Duong thu log dau-cuoi (syslog UDP 514 -> manager -> archives -> canh bao -> indexer)"
if command -v logger >/dev/null 2>&1; then
  marker="smoke$(date +%s)"
  logger -n 127.0.0.1 -P 514 -d --rfc3164 -t lab-app "LOGIN_FAILED user=${marker} src=10.99.99.99" || true

  in_archives=no
  in_alerts=no
  for _ in $(seq 1 15); do
    if [ "$in_archives" = no ] && mgr grep -qF -- "$marker" /var/ossec/logs/archives/archives.json 2>/dev/null; then in_archives=yes; fi
    if [ "$in_alerts" = no ] && mgr sh -c "grep -F -- '$marker' /var/ossec/logs/alerts/alerts.json | grep -qF '\"id\":\"100301\"'" 2>/dev/null; then in_alerts=yes; fi
    if [ "$in_archives" = yes ] && [ "$in_alerts" = yes ]; then break; fi
    sleep 2
  done
  if [ "$in_archives" = yes ]; then
    ok "Dong syslog thu da vao archives.json tren manager"
  else
    bad "Dong syslog thu KHONG vao archives.json" "IP gui phai nam trong allowed-ips (LAB 2); xem: docker compose exec wazuh.manager grep -i 'not allowed' /var/ossec/logs/ossec.log"
  fi
  if [ "$in_alerts" = yes ]; then
    ok "Dong syslog thu sinh canh bao rule 100301 trong alerts.json"
  else
    bad "Dong syslog thu KHONG sinh canh bao rule 100301" "kiem tra muc C o tren"
  fi

  count_docs() { # count_docs <mẫu chỉ mục> <truy vấn>: số tài liệu khớp trên indexer
    curl -sk -u "admin:${INDEXER_PASSWORD}" --max-time 10 "${INDEXER_URL}/$1/_count?q=$2" 2>/dev/null \
      | grep -o '"count":[0-9]*' | head -n 1 | cut -d: -f2
  }
  wait_indexed() { # wait_indexed <mẫu chỉ mục>: chờ tối đa 90 giây đến khi dòng thử có trên indexer
    local n
    for _ in $(seq 1 30); do
      n="$(count_docs "$1" "data.dstuser:${marker}" || true)"
      case "${n:-0}" in ''|0) ;; *) return 0 ;; esac
      sleep 3
    done
    return 1
  }
  # Chỉ kiểm tra trên indexer khi chặng trước đã đạt, để lỗi không bị báo lặp lại.
  if [ "$in_archives" = yes ]; then
    check "Dong thu da vao chi muc wazuh-archives-* tren indexer (qua Filebeat)" \
          "xem: docker compose logs --tail=30 wazuh.manager | grep -i filebeat" wait_indexed 'wazuh-archives-*'
  fi
  if [ "$in_alerts" = yes ]; then
    check "Canh bao 100301 da vao chi muc wazuh-alerts-* tren indexer" \
          "xem: docker compose logs --tail=30 wazuh.manager | grep -i filebeat" wait_indexed 'wazuh-alerts-*'
  fi
else
  note "Khong co lenh logger tren may nay, bo qua kiem tra dau-cuoi" "cai bang: apt-get install -y bsdutils"
fi

# --- F. Thông tin thêm (không tính là lỗi) --------------------------------------------------------
section "F. Agent va chinh sach luu giu"
agents="$(mgr /var/ossec/bin/agent_control -l 2>/dev/null | grep -c ', Active$' || true)"
if [ "${agents:-0}" -ge 1 ] 2>/dev/null; then
  ok "Co ${agents} agent dang ket noi"
else
  note "Chua co agent nao ket noi" "tren may victim chay install-agent.sh (lenh day du in o cuoi setup.sh)"
fi

policy="$(curl -sk -u "admin:${INDEXER_PASSWORD}" --max-time 10 "${INDEXER_URL}/_plugins/_ism/policies" 2>/dev/null \
            | grep -o 'lab-retention-[0-9]*d' | head -n 1 || true)"
if [ -n "$policy" ]; then
  ok "Chinh sach luu giu ${policy} da co tren indexer"
else
  note "Chua co chinh sach luu giu log tren indexer" "chay: sudo bash retention-policy.sh"
fi

# --- Tổng kết -------------------------------------------------------------------------------------
printf '\nTong ket: %d dat, %d loi, %d luu y. Bao cao luu tai siem/%s\n' "$passed" "$failed" "$noted" "$SMOKE_REPORT"
if [ "$failed" -gt 0 ]; then
  echo "Co muc [LOI]: lam theo goi y sau dau '->' roi chay lai smoke-test.sh."
  exit 1
fi
echo "Lab san sang cho cac kich ban trinh dien."
