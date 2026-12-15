#!/usr/bin/env bash
# CHỈ DÙNG TRONG LAB CÔ LẬP. Script này cố ý nới lỏng máy victim để kịch bản brute force SSH
# sinh được log "Failed password": bật đăng nhập SSH bằng mật khẩu và tạo một tài khoản thử nghiệm.
# Không chạy trên máy thật hoặc máy có card mạng nối ra ngoài lab.
#
# Cách dùng (trên máy victim):
#   sudo bash prepare-demo.sh           # chuẩn bị
#   sudo bash prepare-demo.sh --undo    # hoàn nguyên sau khi trình diễn xong

set -euo pipefail

LAB_USER="${LAB_USER:-labuser}"
SSHD_DROPIN=/etc/ssh/sshd_config.d/00-lab-password-auth.conf

log()  { printf '\n[demo] %s\n' "$*"; }
fail() { printf '\n[demo] LOI: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "Hay chay bang sudo"

restart_ssh() {
  sshd -t || fail "Cau hinh sshd khong hop le"
  systemctl restart ssh 2>/dev/null || systemctl restart sshd
}

if [ "${1:-}" = "--undo" ]; then
  log "Hoan nguyen: tat dang nhap bang mat khau cua lab, xoa tai khoan ${LAB_USER}"
  rm -f "$SSHD_DROPIN"
  restart_ssh
  if id "$LAB_USER" >/dev/null 2>&1; then
    userdel -r "$LAB_USER" 2>/dev/null || userdel "$LAB_USER"
  fi
  log "Xong."
  exit 0
fi

# --- 1. Cho phép đăng nhập SSH bằng mật khẩu ----------------------------------------------------
# sshd lấy giá trị ĐẦU TIÊN đọc được, nên tệp phải có tên đứng trước các tệp khác trong sshd_config.d.
# Việc thêm tệp này cũng chính là một thay đổi cấu hình trong /etc/ssh: FIM sẽ sinh cảnh báo 100200.
log "Bat PasswordAuthentication cho sshd (tep ${SSHD_DROPIN})"
[ -d /etc/ssh/sshd_config.d ] || fail "Khong co /etc/ssh/sshd_config.d. Hay cai openssh-server truoc."
echo "PasswordAuthentication yes" > "$SSHD_DROPIN"
restart_ssh

# --- 2. Tài khoản thử nghiệm ---------------------------------------------------------------------
# Mật khẩu ngẫu nhiên: kịch bản chỉ cần các lần đăng nhập SAI, không cần mật khẩu yếu.
if ! id "$LAB_USER" >/dev/null 2>&1; then
  log "Tao tai khoan ${LAB_USER}"
  useradd -m -s /bin/bash "$LAB_USER"
fi
if [ -n "${LAB_USER_PASSWORD:-}" ]; then
  password="$LAB_USER_PASSWORD"
else
  password="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')"
fi
echo "${LAB_USER}:${password}" | chpasswd

# --- 3. Dữ liệu mẫu cho kịch bản giám sát toàn vẹn file -----------------------------------------
mkdir -p /srv/lab-data
touch /var/log/lab-app.log

cat <<EOF

[demo] San sang.
  Tai khoan thu nghiem : ${LAB_USER}
  Mat khau             : ${password}
  (Ghi lai neu can dang nhap dung de thu rule 40112. Chay lai script se doi mat khau.)

  Sau khi trinh dien xong, hoan nguyen bang: sudo bash prepare-demo.sh --undo
EOF
