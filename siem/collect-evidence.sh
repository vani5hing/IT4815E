#!/usr/bin/env bash
# Thu bằng chứng dạng log và cấu hình từ máy SIEM vào thư mục evidence/<ngày-giờ>/
# để đính kèm bảng đối chiếu TCVN 11930:2017. Ảnh chụp dashboard phải tự chụp thêm.
#
# Cách dùng (trên máy ảo SIEM, SAU khi đã chạy các kịch bản trình diễn):
#   sudo bash collect-evidence.sh

set -uo pipefail

cd "$(dirname "$(readlink -f "$0")")" || exit 1

# Mật khẩu của lab nằm trong .env do setup.sh sinh ra.
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

INDEXER_URL="${INDEXER_URL:-https://localhost:9200}"
API_URL="${API_URL:-https://localhost:55000}"
INDEXER_USER="${INDEXER_USER:-admin}"
INDEXER_PASSWORD="${INDEXER_PASSWORD:-SecretPassword}"
API_PASSWORD="${API_PASSWORD:-MyS3cr37P450r.*-}"

OUT="evidence/$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"

mgr()  { docker compose exec -T wazuh.manager "$@"; }
save() { # save <tên tệp> <mô tả> <lệnh...>
  local file="$1" desc="$2"; shift 2
  printf '  %-34s %s\n' "$file" "$desc"
  { echo "# $desc"; echo "# Thu luc: $(date '+%Y-%m-%d %H:%M:%S %Z')"; echo; "$@" 2>&1; } > "$OUT/$file" || true
}
alerts_by_rule() { # alerts_by_rule <biểu thức ID, ví dụ 5760|5763>
  mgr sh -c "grep -E '\"id\":\"($1)\"' /var/ossec/logs/alerts/alerts.json | tail -n 40"
}
http_code() { # http_code <tham số curl...>: chỉ in mã HTTP
  curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "$@" || true
}
credential_check() { # Thử đăng nhập bằng mật khẩu mặc định công khai của bản Docker (mong đợi 401) và mật khẩu của lab (mong đợi 200)
  local auth="${API_URL}/security/user/authenticate"
  echo "Ma HTTP 200 = dang nhap duoc, 401 = bi tu choi. Moi lan thu deu di qua HTTPS:"
  echo "  indexer : ${INDEXER_URL}/"
  echo "  API     : ${auth}"
  echo
  echo "Mat khau MAC DINH cua ban Docker (mong doi 401 neu lab da dung mat khau rieng):"
  echo "  indexer  admin / SecretPassword            : $(http_code -u 'admin:SecretPassword' "${INDEXER_URL}/")"
  echo "  indexer  kibanaserver / kibanaserver       : $(http_code -u 'kibanaserver:kibanaserver' "${INDEXER_URL}/")"
  echo "  indexer  readall / readall (tai khoan mau) : $(http_code -u 'readall:readall' "${INDEXER_URL}/")"
  echo "  API      wazuh-wui / mat khau mac dinh     : $(http_code -u 'wazuh-wui:MyS3cr37P450r.*-' -X POST "$auth")"
  echo "  API      wazuh / wazuh                     : $(http_code -u 'wazuh:wazuh' -X POST "$auth")"
  echo
  echo "Mat khau cua lab trong tep .env (mong doi 200):"
  echo "  indexer  admin                             : $(http_code -u "admin:${INDEXER_PASSWORD}" "${INDEXER_URL}/")"
  echo "  API      wazuh-wui                         : $(http_code -u "wazuh-wui:${API_PASSWORD}" -X POST "$auth")"
  echo
  echo "Kieu mat khau dang dung (LAB_CREDENTIALS): ${LAB_CREDENTIALS:-khong ro}"
}

secret_files() { # Quyền của các tệp chứa mật khẩu và dạng lưu mật khẩu của indexer; không in mật khẩu, không in hash đầy đủ
  local users="${INTERNAL_USERS_FILE:-./config/wazuh_indexer/internal_users.yml}"
  ls -l .env "$users" "${WAZUH_YML_FILE:-./config/wazuh_dashboard/wazuh.yml}"
  echo
  echo "Tai khoan trong tep nguoi dung cua indexer va 7 ky tu dau cua hash mat khau (\$2y\$... la bcrypt):"
  sed -n 's/^\([a-z][a-z_]*\):[[:space:]]*$/  \1/p; s/^[[:space:]]*hash:[[:space:]]*"\(.\{7\}\).*/      hash: \1.../p' "$users"
}

echo "[evidence] Ghi vao $OUT"

# --- Hệ thống và kết nối agent ----------------------------------------------------------------
save 01-containers.txt        "Cac container cua cum Wazuh"                          docker compose ps
save 02-agents.txt            "Danh sach agent va trang thai ket noi"                mgr /var/ossec/bin/agent_control -l
save 03-time-sync-siem.txt    "Dong bo thoi gian tren may SIEM"                      timedatectl

# --- Cấu hình đang chạy trong manager ---------------------------------------------------------
save 10-config-archives.txt   "Cau hinh luu moi su kien (logall_json)"               mgr grep -n -B2 -A1 '<logall_json>' /var/ossec/etc/ossec.conf
save 11-config-syslog.txt     "Cau hinh nhan syslog va kenh agent (cac khoi remote)" mgr sed -n '/<remote>/,/<\/remote>/p' /var/ossec/etc/ossec.conf
save 12-config-active-resp.txt "Cau hinh active response: chan IP va khoa tai khoan"   mgr sed -n '/<active-response>/,/<\/active-response>/p' /var/ossec/etc/ossec.conf
save 13-local-rules.xml       "Rule tuy chinh dang nap"                              mgr cat /var/ossec/etc/rules/local_rules.xml
save 14-local-decoder.xml     "Decoder tuy chinh dang nap"                           mgr cat /var/ossec/etc/decoders/local_decoder.xml
save 15-agent-conf.xml        "Cau hinh tap trung day xuong agent"                   mgr cat /var/ossec/etc/shared/default/agent.conf
save 16-filebeat-archives.txt "Filebeat da bat chi muc hoa archives"                 mgr grep -n -A1 'archives:' /etc/filebeat/filebeat.yml
save 17-config-auth.txt       "Cau hinh dang ky agent (use_password) va quyen cua tep mat khau" \
                              mgr sh -c "sed -n '/<auth>/,/<\/auth>/p' /var/ossec/etc/ossec.conf; echo; ls -l /var/ossec/etc/authd.pass"
save 18-credentials-check.txt "Kiem tra mat khau mac dinh da bi thay"                credential_check
save 19-indexer-users.json    "Cac tai khoan noi bo cua indexer" \
                              curl -sk -u "${INDEXER_USER}:${INDEXER_PASSWORD}" "${INDEXER_URL}/_plugins/_security/api/internalusers?pretty"

# --- Kịch bản 1: thu log tập trung ------------------------------------------------------------
save 20-archives-sample.json  "20 su kien moi nhat trong archives.json (log tho da thu ve)" mgr tail -n 20 /var/ossec/logs/archives/archives.json
save 21-alerts-lab-app.json   "Canh bao tu log ung dung lab-app (rule 100300, 100301)"      alerts_by_rule '100300|100301'

# --- Kịch bản 2: brute force SSH --------------------------------------------------------------
save 30-alerts-ssh.json       "Canh bao dang nhap SSH that bai va brute force"       alerts_by_rule '5710|5712|5760|5763|100100|40111|40112'
save 31-alerts-active-resp.json "Canh bao chan va go chan IP (rule 651, 652)"         alerts_by_rule '651|652'
save 32-alerts-account-lock.json "Canh bao khoa va mo khoa tai khoan (rule 657, disable-account)" \
                              mgr sh -c "grep '\"id\":\"657\"' /var/ossec/logs/alerts/alerts.json | grep 'disable-account' | tail -n 20"

# --- Kịch bản 3: giám sát toàn vẹn file -------------------------------------------------------
save 40-alerts-fim.json       "Canh bao FIM (rule 550, 553, 554, 100200, 100210)"    alerts_by_rule '550|553|554|100200|100210'

# --- Lưu giữ và bảo vệ nhật ký ----------------------------------------------------------------
save 50-log-files.txt         "Tep canh bao va archives tren manager (ban nen .gz va tep .sum kiem tra toan ven)" \
                              mgr sh -c 'ls -lR /var/ossec/logs/alerts /var/ossec/logs/archives | head -n 80'
save 51-indices.txt           "Cac chi muc tren indexer" \
                              curl -sk -u "${INDEXER_USER}:${INDEXER_PASSWORD}" "${INDEXER_URL}/_cat/indices/wazuh-*?v&s=index"
save 52-retention-policy.json "Chinh sach luu giu (ISM)" \
                              curl -sk -u "${INDEXER_USER}:${INDEXER_PASSWORD}" "${INDEXER_URL}/_plugins/_ism/policies?pretty"
save 53-disk.txt              "Dung luong dia con trong tren may SIEM"               df -h /
save 54-retention-explain.json "Chinh sach luu giu dang ap dung tren tung chi muc" \
                              curl -sk -u "${INDEXER_USER}:${INDEXER_PASSWORD}" "${INDEXER_URL}/_plugins/_ism/explain/wazuh-*?pretty"
save 55-secret-files.txt      "Quyen cua cac tep chua mat khau; indexer chi luu hash" secret_files

echo "[evidence] Xong. Tep rong nghia la kich ban tuong ung chua sinh canh bao."
echo "[evidence] Thu muc evidence/ chua dia chi IP va ten tai khoan cua lab: xem lai truoc khi dua len Git."
