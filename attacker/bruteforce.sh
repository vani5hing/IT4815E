#!/usr/bin/env bash
# Kịch bản 2 - mô phỏng brute force SSH từ máy host (Linux, macOS hoặc WSL trên Windows).
# CHỈ dùng với máy victim trong mạng host-only của lab: script từ chối mọi đích nằm ngoài dải lab.
#
# Cách dùng:
#   bash bruteforce.sh                       # đích mặc định 192.168.56.20, tài khoản labuser
#   bash bruteforce.sh 192.168.56.20 labuser
#   MODE=users bash bruteforce.sh            # thử nhiều tài khoản KHÔNG tồn tại (rule 5710, 5712)
#
# Biến môi trường:
#   LAB_PREFIX  phần đầu địa chỉ của mạng lab (mặc định "192.168.56."), đổi nếu mạng host-only khác dải
#
# Cần cài Hydra:  sudo apt install -y hydra     (macOS: brew install hydra)
#
# Kết quả mong đợi trên dashboard (Threat Hunting):
#   5760 nhiều lần -> 100100 (5 lần trong 60 giây) -> 651 (IP bị chặn) -> 652 (gỡ chặn sau 180 giây)
#   Rule gốc 5763 (8 lần trong 120 giây) thường không kịp xuất hiện: sau cảnh báo 100100 nó cần thêm
#   8 lần sai mới, trong khi IP đã bị chặn.
#   Khi IP đã bị chặn, Hydra sẽ báo lỗi kết nối: đó là dấu hiệu active response hoạt động.

set -euo pipefail

TARGET="${1:-192.168.56.20}"
USER_NAME="${2:-labuser}"
MODE="${MODE:-passwords}"
LAB_PREFIX="${LAB_PREFIX:-192.168.56.}"

cd "$(dirname "$0")"

reject() {
  echo "Tu choi: ${TARGET} khong phai dia chi IPv4 thuoc dai mang lab ${LAB_PREFIX}x." >&2
  echo "Kich ban tan cong chi duoc chay trong moi truong lab co lap." >&2
  exit 1
}

# Đích phải là địa chỉ IPv4 viết bằng số (không nhận tên miền) và nằm trong dải lab.
printf '%s' "$TARGET" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' || reject
case "$TARGET" in
  "$LAB_PREFIX"*) ;;
  *) reject ;;
esac

command -v hydra >/dev/null 2>&1 || { echo "Chua cai hydra. Ubuntu/WSL: sudo apt install -y hydra" >&2; exit 1; }

echo "[attacker] Dich: ${TARGET} | che do: ${MODE} | bat dau luc $(date '+%H:%M:%S')"

if [ "$MODE" = users ]; then
  # Nhiều tài khoản không tồn tại, một mật khẩu sai.
  hydra -t 4 -L users.txt -p lab-wrong-00 "$TARGET" ssh || true
else
  # Một tài khoản có thật, nhiều mật khẩu sai.
  hydra -t 4 -l "$USER_NAME" -P passwords.txt "$TARGET" ssh || true
fi

echo "[attacker] Ket thuc luc $(date '+%H:%M:%S'). Thu 'ping ${TARGET}' ngay: neu mat goi thi IP cua ban dang bi chan (180 giay)."
