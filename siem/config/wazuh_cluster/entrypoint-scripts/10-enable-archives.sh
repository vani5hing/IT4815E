#!/bin/bash
# Chạy bên trong container wazuh.manager, trước khi manager và Filebeat khởi động
# (image wazuh-manager chạy mọi tệp *.sh trong /entrypoint-scripts).
#
# Việc làm: bật module "archives" của Filebeat để toàn bộ sự kiện trong
# /var/ossec/logs/archives/archives.json được đưa vào chỉ mục wazuh-archives-* của indexer.
# Image đặt lại filebeat.yml về mặc định mỗi khi container được tạo mới, nên phải bật lại ở đây.

set -e

FILEBEAT_YML=/etc/filebeat/filebeat.yml

# Tìm dòng "archives:" rồi đổi "enabled: false" ở dòng kế tiếp thành "enabled: true".
sed -i '/^[[:space:]]*archives:[[:space:]]*$/{n;s/enabled:[[:space:]]*false/enabled: true/}' "$FILEBEAT_YML"

if grep -A1 '^[[:space:]]*archives:' "$FILEBEAT_YML" | grep -q 'enabled: true'; then
  echo "[lab] Filebeat: da bat chi muc hoa archives (wazuh-archives-*)"
else
  echo "[lab] CANH BAO: khong bat duoc archives trong $FILEBEAT_YML" >&2
fi
