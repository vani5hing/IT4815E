#!/usr/bin/env bash
# Kịch bản 1 - thu log tập trung: sinh vài dòng log của ứng dụng mẫu "lab-app" theo hai đường.
#
#   Đường 1 (qua agent)  : ghi vào /var/log/lab-app.log, agent đọc tệp và gửi về manager.
#   Đường 2 (không agent): gửi syslog UDP 514 thẳng tới manager, giống thiết bị mạng hoặc
#                          phần mềm của nhóm khác không cài agent. Chỉ chạy khi có WAZUH_MANAGER.
#
# Cách dùng (trên máy victim):
#   sudo bash demo-app-log.sh
#   sudo WAZUH_MANAGER=192.168.56.10 bash demo-app-log.sh
#
# Kết quả mong đợi:
#   * cảnh báo rule 100301 (mức 5) cho các dòng LOGIN_FAILED;
#   * các dòng còn lại không sinh cảnh báo nhưng vẫn nằm trong kho archives (wazuh-archives-*).

set -euo pipefail

LOG_FILE=/var/log/lab-app.log
HOST="$(hostname)"

[ "$(id -u)" -eq 0 ] || { echo "Hay chay bang sudo" >&2; exit 1; }

# Định dạng thời gian syslog chuẩn (ví dụ "Dec 14 10:00:00"). LC_ALL=C để tên tháng luôn là tiếng Anh.
stamp() { LC_ALL=C date '+%b %e %H:%M:%S'; }

write_line() { # write_line <nội dung>
  echo "$(stamp) ${HOST} lab-app[$$]: $1" >> "$LOG_FILE"
  echo "  da ghi: $1"
}

echo "[demo] Duong 1: ghi vao ${LOG_FILE}"
write_line "LOGIN_OK user=alice src=192.168.56.1"
write_line "LOGIN_FAILED user=admin src=192.168.56.1"
write_line "CONFIG_CHANGED user=alice src=192.168.56.1"

if [ -n "${WAZUH_MANAGER:-}" ]; then
  echo "[demo] Duong 2: gui syslog UDP 514 toi ${WAZUH_MANAGER}"
  logger -n "$WAZUH_MANAGER" -P 514 -d --rfc3164 -t lab-app "LOGIN_FAILED user=bob src=192.168.56.20"
  echo "  da gui: LOGIN_FAILED user=bob src=192.168.56.20"
fi

echo "[demo] Canh bao : Threat Hunting, bo loc  rule.id: 100301"
echo "[demo] Log tho  : Discover, index pattern wazuh-archives-*, bo loc  decoder.name: lab-app"
