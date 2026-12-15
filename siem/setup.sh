#!/usr/bin/env bash
# Cài đặt cụm Wazuh (manager + indexer + dashboard) trên máy ảo SIEM bằng Docker Compose.
# Chạy lại nhiều lần được: bước nào đã xong thì bỏ qua.
#
# Cách dùng (trên máy ảo SIEM, Ubuntu):
#   sudo bash setup.sh
#
# Ở lần chạy đầu, script sinh mật khẩu ngẫu nhiên cho các tài khoản admin, kibanaserver, wazuh-wui
# và mật khẩu đăng ký agent, rồi lưu vào tệp .env (không đưa lên Git). Các lần chạy sau dùng lại tệp đó.
#
#   sudo LAB_DEFAULT_PASSWORDS=yes bash setup.sh   # giữ mật khẩu mặc định của bản Docker (không khuyến nghị)
#
# Yêu cầu: máy ảo có Internet (qua card NAT) ở lần chạy đầu để tải image; RAM từ 6 GB (nên 8 GB), đĩa trống từ 30 GB.

set -euo pipefail
export LC_ALL=C

cd "$(dirname "$(readlink -f "$0")")"

CERT_DIR=config/wazuh_indexer_ssl_certs
GEN_DIR=config/generated
ENV_FILE=.env
DASHBOARD_URL=https://localhost
PROJECT="${COMPOSE_PROJECT_NAME:-$(basename "$PWD" | tr '[:upper:]' '[:lower:]')}"

log()  { printf '\n[setup] %s\n' "$*"; }
fail() { printf '\n[setup] LOI: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "Hay chay bang sudo: sudo bash setup.sh"

# --- 1. Docker Engine và Docker Compose ------------------------------------------------------
if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  log "Cai Docker Engine va Docker Compose tu kho Ubuntu"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y docker.io docker-compose-v2 curl ca-certificates
fi
command -v curl >/dev/null 2>&1 || apt-get install -y curl
systemctl enable --now docker
docker compose version >/dev/null 2>&1 || fail "Chua co 'docker compose'. Cai theo https://docs.docker.com/engine/install/ubuntu/ roi chay lai."
log "Docker: $(docker --version) | $(docker compose version)"

# --- 2. Tham số nhân mà Wazuh indexer (OpenSearch) bắt buộc phải có --------------------------
log "Dat vm.max_map_count=262144 (giu lai sau khi khoi dong lai may)"
sysctl -w vm.max_map_count=262144 >/dev/null
echo "vm.max_map_count=262144" > /etc/sysctl.d/99-wazuh-lab.conf

# --- 3. Thông tin đăng nhập riêng của lab -----------------------------------------------------
# Bản Docker của Wazuh có mật khẩu mặc định công khai. Bước này thay chúng bằng mật khẩu ngẫu nhiên
# TRƯỚC lần khởi động đầu tiên: indexer nạp tệp người dùng khi tạo chỉ mục bảo mật lần đầu,
# nên không cần chạy thêm công cụ nào sau đó.

random_alnum() { # random_alnum <số ký tự>: chuỗi ngẫu nhiên chỉ gồm chữ và số
  local n="$1" raw=""
  while [ "${#raw}" -lt "$n" ]; do
    raw="${raw}$(head -c 256 /dev/urandom | tr -dc 'A-Za-z0-9')"
  done
  printf '%s' "${raw:0:n}"
}

# Mật khẩu chỉ gồm chữ, số và dấu "-": các script khởi động của image chèn mật khẩu vào tệp cấu hình
# bằng sed và echo, nên những ký tự như | & ' " \ $ * sẽ làm hỏng cấu hình.
new_password() { # 28 ký tự: có chữ hoa, chữ thường, chữ số và một ký hiệu "-" (đúng yêu cầu của Wazuh API)
  local p
  while :; do
    p="$(random_alnum 27)"
    case "$p" in *[A-Z]*) ;; *) continue ;; esac
    case "$p" in *[a-z]*) ;; *) continue ;; esac
    case "$p" in *[0-9]*) ;; *) continue ;; esac
    break
  done
  printf '%s-%s' "${p:0:13}" "${p:13}"
}

hash_password() { # hash_password <mật khẩu>: in ra hash bcrypt, tính bằng công cụ hash.sh có sẵn trong image indexer
  local pw="$1" tool=/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh out
  # Hash bcrypt bắt đầu bằng "$2y$" (ký tự $ ở đây là chữ thường, không phải biến của shell).
  # shellcheck disable=SC2016
  out="$(LAB_PW="$pw" docker run --rm -e LAB_PW "$INDEXER_IMAGE" bash "$tool" -env LAB_PW 2>/dev/null \
          | tr -d '\r' | grep -E '^\$2[aby]\$' | tail -n 1 || true)"
  if [ -z "$out" ]; then
    # shellcheck disable=SC2016
    out="$(docker run --rm "$INDEXER_IMAGE" bash "$tool" -p "$pw" 2>/dev/null \
            | tr -d '\r' | grep -E '^\$2[aby]\$' | tail -n 1 || true)"
  fi
  [ -n "$out" ] || return 1
  printf '%s' "$out"
}

has_existing_data() { # đã từng khởi động cụm trên máy này chưa (còn volume dữ liệu của indexer)
  docker volume ls -q \
    --filter "label=com.docker.compose.project=${PROJECT}" \
    --filter "label=com.docker.compose.volume=wazuh-indexer-data" | grep -q .
}

write_env() { # write_env <mk admin> <mk kibanaserver> <mk API> <tệp người dùng indexer> <tệp wazuh.yml> <kiểu>
  ( umask 077
    cat > "$ENV_FILE" <<EOF
# Tep do setup.sh sinh ra. KHONG dua len Git (da co trong .gitignore).
# Docker Compose tu doc tep nay; cac script trong siem/ cung dung no.
INDEXER_PASSWORD=$1
DASHBOARD_PASSWORD=$2
API_PASSWORD=$3
WAZUH_ENROLLMENT_PASSWORD=$(random_alnum 32)
INTERNAL_USERS_FILE=$4
WAZUH_YML_FILE=$5
LAB_CREDENTIALS=$6
EOF
  )
}

if [ -f "$ENV_FILE" ]; then
  log "Da co tep ${ENV_FILE}: dung lai thong tin dang nhap da sinh truoc do"

elif [ "${LAB_DEFAULT_PASSWORDS:-no}" = yes ]; then
  log "LAB_DEFAULT_PASSWORDS=yes: giu mat khau mac dinh cua ban Docker, chi sinh mat khau dang ky agent"
  write_env 'SecretPassword' 'kibanaserver' 'MyS3cr37P450r.*-' \
            ./config/wazuh_indexer/internal_users.yml ./config/wazuh_dashboard/wazuh.yml default

elif has_existing_data; then
  cat >&2 <<EOF

[setup] DUNG LAI: may nay con du lieu Wazuh cua lan cai truoc, nhung khong co tep ${ENV_FILE}.
Indexer chi nap mat khau tu tep cau hinh o LAN KHOI DONG DAU TIEN, nen khong ap mat khau moi len du lieu cu duoc.
Chon mot trong hai cach:

  1. Cai lai voi mat khau rieng (nen dung). Lenh nay XOA canh bao, chi muc va khoa agent cua lab:
       sudo docker compose down -v
       sudo bash setup.sh
     Sau do dang ky lai agent tren may victim: them REENROLL=yes vao lenh cai agent ma setup.sh in ra.

  2. Giu du lieu cu. Chi dung khi lan cai truoc chay bang mat khau mac dinh cua ban Docker:
       sudo LAB_DEFAULT_PASSWORDS=yes bash setup.sh
EOF
  exit 1

else
  INDEXER_IMAGE="$(sed -n 's/^[[:space:]]*image:[[:space:]]*\(wazuh\/wazuh-indexer:[^[:space:]]*\)[[:space:]]*$/\1/p' docker-compose.yml | head -n 1)"
  [ -n "$INDEXER_IMAGE" ] || fail "Khong tim thay image wazuh-indexer trong docker-compose.yml"

  log "Sinh mat khau rieng cho lab (tai image ${INDEXER_IMAGE} de bam mat khau, co the mat vai phut)"
  docker pull -q "$INDEXER_IMAGE" >/dev/null \
    || fail "Khong tai duoc image ${INDEXER_IMAGE}. Kiem tra ket noi Internet cua may ao roi chay lai."

  hint="Co the chay tam bang mat khau mac dinh: sudo LAB_DEFAULT_PASSWORDS=yes bash setup.sh"
  indexer_pw="$(new_password)"
  dashboard_pw="$(new_password)"
  api_pw="$(new_password)"
  admin_hash="$(hash_password "$indexer_pw")"    || fail "Khong bam duoc mat khau bang cong cu hash.sh cua image indexer. ${hint}"
  kibana_hash="$(hash_password "$dashboard_pw")" || fail "Khong bam duoc mat khau bang cong cu hash.sh cua image indexer. ${hint}"

  mkdir -p "$GEN_DIR"
  ( umask 077
    cat > "$GEN_DIR/internal_users.yml" <<EOF
---
# Tep do setup.sh sinh ra. KHONG dua len Git.
# Chi giu hai tai khoan ma cum Wazuh dung; bon tai khoan mau khac cua ban Docker
# (kibanaro, logstash, readall, snapshotrestore) da bi loai.
# Indexer nap tep nay o lan khoi dong dau tien, khi chua co chi muc bao mat.

_meta:
  type: "internalusers"
  config_version: 2

admin:
  hash: "${admin_hash}"
  reserved: true
  backend_roles:
  - "admin"
  description: "Lab admin user"

kibanaserver:
  hash: "${kibana_hash}"
  reserved: true
  description: "Lab kibanaserver user"
EOF
    cat > "$GEN_DIR/wazuh.yml" <<EOF
# Tep do setup.sh sinh ra. KHONG dua len Git: co chua mat khau cua tai khoan API.
hosts:
  - 1513629884013:
      url: "https://wazuh.manager"
      port: 55000
      username: wazuh-wui
      password: "${api_pw}"
      run_as: true
EOF
  )
  # Tiến trình trong container indexer và dashboard chạy bằng UID 1000 nên phải đọc được hai tệp này.
  chown 1000:1000 "$GEN_DIR/internal_users.yml" "$GEN_DIR/wazuh.yml"
  chmod 640 "$GEN_DIR/internal_users.yml" "$GEN_DIR/wazuh.yml"

  write_env "$indexer_pw" "$dashboard_pw" "$api_pw" \
            "./$GEN_DIR/internal_users.yml" "./$GEN_DIR/wazuh.yml" generated
  log "Da ghi mat khau vao ${ENV_FILE} (chi root doc duoc)"
fi

# Nạp các biến vừa sinh (hoặc đã có) để kiểm tra và in hướng dẫn ở cuối.
set -a
# shellcheck disable=SC1090
. "./$ENV_FILE"
set +a

for var in INDEXER_PASSWORD DASHBOARD_PASSWORD API_PASSWORD WAZUH_ENROLLMENT_PASSWORD INTERNAL_USERS_FILE WAZUH_YML_FILE; do
  [ -n "${!var:-}" ] || fail "Tep ${ENV_FILE} thieu bien ${var}. Xem README, muc 'Mat khau cua lab', de tao lai."
done
lost="Tep nay di cung ${ENV_FILE}; neu da mat thi cai lai tu dau: sudo docker compose down -v, xoa ${ENV_FILE}, roi chay lai setup.sh."
[ -f "$INTERNAL_USERS_FILE" ] || fail "Khong thay tep ${INTERNAL_USERS_FILE} ghi trong ${ENV_FILE}. ${lost}"
[ -f "$WAZUH_YML_FILE" ]      || fail "Khong thay tep ${WAZUH_YML_FILE} ghi trong ${ENV_FILE}. ${lost}"

# --- 4. Chứng chỉ TLS nội bộ giữa manager, indexer và dashboard ------------------------------
if [ -f "$CERT_DIR/root-ca.pem" ] && [ -f "$CERT_DIR/wazuh.indexer.pem" ]; then
  log "Da co chung chi trong $CERT_DIR, bo qua buoc sinh chung chi"
else
  log "Sinh chung chi TLS (chi lam mot lan)"
  docker compose -f generate-indexer-certs.yml run --rm generator \
    || fail "Khong sinh duoc chung chi. Kiem tra ket noi Internet cua may ao roi chay lai."
  [ -f "$CERT_DIR/root-ca.pem" ] || fail "Buoc sinh chung chi chay xong nhung khong thay $CERT_DIR/root-ca.pem."
fi

# --- 5. Khởi động cụm -------------------------------------------------------------------------
log "Khoi dong cum Wazuh (lan dau phai tai khoang 3-4 GB image)"
docker compose up -d

# --- 6. Chờ dashboard sẵn sàng ----------------------------------------------------------------
log "Cho dashboard san sang (thuong 1-3 phut, toi da 10 phut)"
ready=no
for _ in $(seq 1 120); do
  code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "$DASHBOARD_URL/" || true)
  case "$code" in
    200|301|302|401) ready=yes; break ;;
  esac
  sleep 5
done

docker compose ps

if [ "$ready" != yes ]; then
  fail "Dashboard chua tra loi. Xem log: docker compose logs --tail=50 wazuh.indexer wazuh.dashboard"
fi

# --- 7. Kiểm tra manager ----------------------------------------------------------------------
log "Trang thai cac tien trinh cua manager"
docker compose exec -T wazuh.manager /var/ossec/bin/wazuh-control status || true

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

# Manager khởi động các tiến trình lần lượt, nên chờ tối đa 2 phút trước khi kết luận.
analysisd_ok=no
for _ in $(seq 1 24); do
  if analysisd_running; then analysisd_ok=yes; break; fi
  sleep 5
done

if [ "$analysisd_ok" = yes ]; then
  log "wazuh-analysisd dang chay: rule va decoder tuy chinh hop le"
else
  printf '\n[setup] wazuh-analysisd khong chay. Thuong do loi cu phap trong local_rules.xml hoac local_decoder.xml.\n' >&2
  printf '[setup] 30 dong cuoi cua ossec.log:\n' >&2
  docker compose exec -T wazuh.manager tail -n 30 /var/ossec/logs/ossec.log >&2 || true
  fail "Manager chua phan tich duoc log. Sua loi tren roi chay: sudo bash apply-config.sh"
fi

ip_list=$(hostname -I 2>/dev/null || true)
cat <<EOF

[setup] HOAN TAT.
  Dashboard : https://<IP may SIEM>   (cac IP cua may nay: ${ip_list})
  Tai khoan : admin
  Mat khau  : ${INDEXER_PASSWORD}
  Trinh duyet se canh bao chung chi tu ky: chon tiep tuc truy cap.
  Moi mat khau cua lab nam trong tep siem/${ENV_FILE} (chi root doc duoc, khong dua len Git).
EOF

if [ "${LAB_CREDENTIALS:-}" = default ]; then
  printf '  CANH BAO: lab dang dung mat khau mac dinh cong khai cua ban Docker.\n'
fi

cat <<EOF

  Buoc tiep theo:
    1. Tu kiem tra toan bo lab   : sudo bash smoke-test.sh
    2. Chinh sach luu log 100 ngay: sudo bash retention-policy.sh
    3. Tren may victim, trong thu muc victim/ (lenh da kem mat khau dang ky agent):
         sudo WAZUH_MANAGER=<IP may SIEM> WAZUH_REGISTRATION_PASSWORD=${WAZUH_ENROLLMENT_PASSWORD} bash install-agent.sh
    4. Tren dashboard: tao index pattern wazuh-archives-* (xem README)
EOF
