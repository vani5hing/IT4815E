#!/usr/bin/env bash
# Áp dụng lại cấu hình sau khi sửa một trong các tệp trong config/wazuh_cluster/:
#   wazuh_manager.conf, local_rules.xml, local_decoder.xml, agent.conf
#
# Việc làm: kiểm tra cú pháp XML, khởi động lại container manager (image sẽ chép các tệp
# vào /var/ossec), rồi kiểm tra bộ máy phân tích đã chạy lại chưa.
#
# Cách dùng (trên máy ảo SIEM):
#   sudo bash apply-config.sh

set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"

CONF_DIR=config/wazuh_cluster
FILES="wazuh_manager.conf local_rules.xml local_decoder.xml agent.conf"

log() { printf '\n[apply] %s\n' "$*"; }

# --- 1. Kiểm tra cú pháp XML trước khi khởi động lại ------------------------------------------
# Tệp cấu hình Wazuh có thể chứa nhiều phần tử gốc nên được bọc tạm trong một thẻ <root> để kiểm tra.
if command -v python3 >/dev/null 2>&1; then
  log "Kiem tra cu phap XML"
  for f in $FILES; do
    python3 - "$CONF_DIR/$f" <<'PY'
import sys
import xml.dom.minidom

path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    data = fh.read()
try:
    xml.dom.minidom.parseString("<root>" + data + "</root>")
except Exception as exc:
    print(f"  LOI   {path}: {exc}")
    sys.exit(1)
print(f"  OK    {path}")
PY
  done
else
  log "Khong co python3, bo qua buoc kiem tra cu phap XML"
fi

analysisd_running() { # wazuh-analysisd có đang chạy không
  # Lấy kết quả vào biến rồi mới so khớp: "wazuh-control status" trả mã thoát 1 khi có tiến trình
  # tuỳ chọn không chạy (wazuh-clusterd, wazuh-maild...), nên không được nối thẳng vào grep dưới "pipefail".
  local status
  status="$(docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-control status 2>/dev/null || true)"
  case "$status" in
    *"wazuh-analysisd is running"*) return 0 ;;
  esac
  return 1
}

# --- 2. Khởi động lại manager ------------------------------------------------------------------
log "Khoi dong lai container wazuh.manager"
docker compose restart wazuh.manager

# --- 3. Chờ bộ máy phân tích chạy lại ---------------------------------------------------------
log "Cho wazuh-analysisd chay lai (toi da 2 phut)"
ok=no
for _ in $(seq 1 24); do
  if analysisd_running; then
    ok=yes
    break
  fi
  sleep 5
done

if [ "$ok" = yes ]; then
  log "Xong: manager da nap cau hinh moi. Agent se nhan agent.conf moi trong vong khoang 1 phut."
else
  printf '\n[apply] LOI: wazuh-analysisd khong chay. Cac dong loi gan nhat trong ossec.log:\n' >&2
  docker compose exec -T wazuh.manager sh -c "grep -E 'ERROR|CRITICAL' /var/ossec/logs/ossec.log | tail -n 20" >&2 || true
  exit 1
fi
