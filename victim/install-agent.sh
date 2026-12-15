#!/usr/bin/env bash
# Cài Wazuh agent trên máy victim (Ubuntu Server) và trỏ về manager trên máy SIEM.
# Chạy lại nhiều lần được: đã cài rồi thì chỉ cập nhật địa chỉ manager, mật khẩu đăng ký và khởi động lại agent.
#
# Cách dùng (trên máy victim). Lệnh đầy đủ, kèm mật khẩu, được setup.sh in ra ở cuối trên máy SIEM:
#   sudo WAZUH_MANAGER=192.168.56.10 WAZUH_REGISTRATION_PASSWORD=<mật khẩu đăng ký> bash install-agent.sh
#
# Biến môi trường:
#   WAZUH_MANAGER                IP máy SIEM                                   (mặc định 192.168.56.10)
#   WAZUH_REGISTRATION_PASSWORD  mật khẩu đăng ký agent, lấy ở dòng WAZUH_ENROLLMENT_PASSWORD
#                                trong tệp siem/.env trên máy SIEM
#   WAZUH_VERSION                phiên bản agent, KHÔNG được mới hơn manager     (mặc định 4.14.11)
#   REENROLL=yes                 xoá khoá cũ và đăng ký lại; dùng sau khi máy SIEM bị cài lại từ đầu
#
# Cấu hình giám sát (nguồn log bổ sung, FIM) KHÔNG nằm ở đây: manager đẩy xuống qua agent.conf.

set -euo pipefail

WAZUH_MANAGER="${WAZUH_MANAGER:-192.168.56.10}"
WAZUH_VERSION="${WAZUH_VERSION:-4.14.11}"
WAZUH_REGISTRATION_PASSWORD="${WAZUH_REGISTRATION_PASSWORD:-}"
REENROLL="${REENROLL:-no}"
OSSEC_DIR=/var/ossec
OSSEC_CONF="$OSSEC_DIR/etc/ossec.conf"

log()  { printf '\n[agent] %s\n' "$*"; }
fail() { printf '\n[agent] LOI: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "Hay chay bang sudo"
export DEBIAN_FRONTEND=noninteractive

if [ -z "$WAZUH_REGISTRATION_PASSWORD" ]; then
  log "LUU Y: chua co WAZUH_REGISTRATION_PASSWORD. Manager cua lab yeu cau mat khau khi dang ky agent;"
  echo "        neu agent khong ket noi duoc, chay lai voi mat khau lay tu tep siem/.env tren may SIEM."
fi

# --- 1. Gói phụ thuộc ---------------------------------------------------------------------------
# iptables: script firewall-drop của active response dùng để chặn IP tấn công.
log "Cai goi phu thuoc"
apt-get update
apt-get install -y curl gnupg apt-transport-https iptables

# --- 2. Kho gói Wazuh ---------------------------------------------------------------------------
if [ ! -s /usr/share/keyrings/wazuh.gpg ]; then
  log "Them khoa GPG cua kho Wazuh"
  gnupg_tmp="$(mktemp -d)"   # thư mục làm việc tạm của gpg, tránh tạo ~/.gnupg thuộc quyền root
  curl -fsS https://packages.wazuh.com/key/GPG-KEY-WAZUH \
    | GNUPGHOME="$gnupg_tmp" gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  rm -rf "$gnupg_tmp"
  chmod 644 /usr/share/keyrings/wazuh.gpg
fi
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  > /etc/apt/sources.list.d/wazuh.list
apt-get update

# --- 3. Tạo sẵn các đường dẫn mà cấu hình tập trung sẽ giám sát --------------------------------
# Tạo TRƯỚC khi agent khởi động để chế độ giám sát thời gian thực gắn được vào thư mục.
mkdir -p /srv/lab-data
touch /var/log/lab-app.log

# --- 4. Cài agent -------------------------------------------------------------------------------
if dpkg -s wazuh-agent >/dev/null 2>&1; then
  log "wazuh-agent da duoc cai, bo qua buoc cai dat"
else
  log "Cai wazuh-agent ${WAZUH_VERSION}, manager = ${WAZUH_MANAGER}"
  WAZUH_MANAGER="$WAZUH_MANAGER" WAZUH_REGISTRATION_PASSWORD="$WAZUH_REGISTRATION_PASSWORD" \
    apt-get install -y "wazuh-agent=${WAZUH_VERSION}-1"
fi

# Bảo đảm agent trỏ đúng manager (kể cả khi chạy lại script với IP khác).
sed -i "s|<address>[^<]*</address>|<address>${WAZUH_MANAGER}</address>|" "$OSSEC_CONF"

# Mật khẩu đăng ký: agent đọc từ etc/authd.pass khi xin khoá ở cổng 1515 của manager.
if [ -n "$WAZUH_REGISTRATION_PASSWORD" ]; then
  printf '%s\n' "$WAZUH_REGISTRATION_PASSWORD" > "$OSSEC_DIR/etc/authd.pass"
  chown root:wazuh "$OSSEC_DIR/etc/authd.pass"
  chmod 640 "$OSSEC_DIR/etc/authd.pass"
fi

# Giữ nguyên phiên bản: agent mới hơn manager sẽ không kết nối được.
echo "wazuh-agent hold" | dpkg --set-selections

# --- 5. Đồng bộ thời gian -----------------------------------------------------------------------
# Thời gian lệch giữa các máy làm sai thứ tự sự kiện khi đối chiếu log.
timedatectl set-ntp true 2>/dev/null || log "Khong bat duoc NTP tu dong, hay kiem tra bang lenh: timedatectl"

# --- 6. Khởi động --------------------------------------------------------------------------------
systemctl daemon-reload
systemctl enable wazuh-agent

if [ "$REENROLL" = yes ]; then
  # Manager đã bị cài lại nên không còn nhận khoá cũ: xoá khoá để agent tự đăng ký lại khi khởi động.
  log "REENROLL=yes: xoa khoa cu, agent se dang ky lai voi manager"
  systemctl stop wazuh-agent 2>/dev/null || true
  : > "$OSSEC_DIR/etc/client.keys"
fi

systemctl restart wazuh-agent

log "Cho agent dang ky va ket noi toi manager"
connected=no
for _ in $(seq 1 24); do
  if grep -q "^status='connected'" "$OSSEC_DIR/var/run/wazuh-agentd.state" 2>/dev/null; then
    connected=yes
    break
  fi
  sleep 5
done

if [ "$connected" = yes ]; then
  log "HOAN TAT: agent da ket noi toi ${WAZUH_MANAGER}."
  echo "  Kiem tra tren dashboard: muc Agents management > Summary, agent ten '$(hostname)' o trang thai Active."
else
  printf '\n[agent] CANH BAO: agent chua ket noi sau 2 phut. Cac nguyen nhan thuong gap:\n' >&2
  echo "  - Thieu hoac sai mat khau dang ky: chay lai voi WAZUH_REGISTRATION_PASSWORD=<gia tri trong siem/.env>." >&2
  echo "  - May SIEM vua duoc cai lai tu dau: chay lai va them REENROLL=yes." >&2
  echo "  - Mang: tu may nay phai ket noi duoc toi ${WAZUH_MANAGER} cong 1514/tcp va 1515/tcp." >&2
  echo "  Log cua agent, 20 dong cuoi (/var/ossec/logs/ossec.log):" >&2
  tail -n 20 "$OSSEC_DIR/logs/ossec.log" >&2 || true
  exit 1
fi
