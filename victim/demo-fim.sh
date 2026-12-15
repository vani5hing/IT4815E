#!/usr/bin/env bash
# Kịch bản 3 - giám sát toàn vẹn file: tạo, sửa, xoá một tệp trong thư mục dữ liệu quan trọng
# và thay đổi cấu hình SSH. Mỗi thao tác cách nhau vài giây để cảnh báo tách bạch.
#
# Cách dùng (trên máy victim, sau khi agent đã nhận cấu hình tập trung):
#   sudo bash demo-fim.sh
#
# Kết quả mong đợi trên dashboard (File Integrity Monitoring > Events):
#   tạo tệp   -> rule 100210 (rule con của 554)
#   sửa tệp   -> rule 100210 (rule con của 550), có trường diff ghi phần nội dung thay đổi
#   xoá tệp   -> rule 100210 (rule con của 553)
#   sửa /etc/ssh/sshd_config -> rule 100200 (rule con của 550, mức 10)

set -euo pipefail

DATA_FILE=/srv/lab-data/hop-dong.txt
SSHD_CONFIG=/etc/ssh/sshd_config
MARK="# lab-fim-test"
PAUSE="${PAUSE:-8}"

[ "$(id -u)" -eq 0 ] || { echo "Hay chay bang sudo" >&2; exit 1; }
[ -d /srv/lab-data ] || { echo "Chua co /srv/lab-data. Hay chay install-agent.sh truoc." >&2; exit 1; }

step() { printf '\n[fim] %s\n' "$*"; }

step "1/4 Tao tep ${DATA_FILE}"
echo "Hop dong so 01 - gia tri 100 trieu dong" > "$DATA_FILE"
sleep "$PAUSE"

step "2/4 Sua noi dung tep"
echo "Sua doi trai phep: gia tri 900 trieu dong" >> "$DATA_FILE"
sleep "$PAUSE"

step "3/4 Xoa tep"
rm -f "$DATA_FILE"
sleep "$PAUSE"

step "4/4 Thay doi cau hinh SSH: them mot dong chu thich vao ${SSHD_CONFIG}"
echo "${MARK} $(date +%s)" >> "$SSHD_CONFIG"
sleep "$PAUSE"

step "Don dep: go dong chu thich vua them (sinh them mot canh bao thay doi)"
sed -i "/^${MARK}/d" "$SSHD_CONFIG"

step "Xong. Xem tren dashboard: File Integrity Monitoring > Events, bo loc  rule.id:(100200 OR 100210)"
