#!/bin/bash
# Chạy bên trong container wazuh.manager, trước khi manager khởi động
# (image wazuh-manager chạy mọi tệp *.sh trong /entrypoint-scripts theo thứ tự tên).
#
# Việc làm: ghi mật khẩu đăng ký agent vào /var/ossec/etc/authd.pass.
# Cấu hình manager của lab đặt <use_password>yes</use_password> (chỗ "LAB 5"), nên agent nào
# không xuất trình đúng mật khẩu này sẽ không đăng ký được.
# Mật khẩu lấy từ biến môi trường WAZUH_ENROLLMENT_PASSWORD, do setup.sh sinh và lưu trong .env.

set -e

PASS_FILE=/var/ossec/etc/authd.pass

if [ -n "${WAZUH_ENROLLMENT_PASSWORD:-}" ]; then
  printf '%s\n' "$WAZUH_ENROLLMENT_PASSWORD" > "$PASS_FILE"
  chown root:wazuh "$PASS_FILE"
  chmod 640 "$PASS_FILE"
  echo "[lab] authd: da dat mat khau dang ky agent tu bien WAZUH_ENROLLMENT_PASSWORD"
else
  echo "[lab] CANH BAO: bien WAZUH_ENROLLMENT_PASSWORD rong. wazuh-authd se tu sinh mat khau ngau nhien;" >&2
  echo "[lab]           xem bang lenh: grep 'Random password' /var/ossec/logs/ossec.log" >&2
fi
