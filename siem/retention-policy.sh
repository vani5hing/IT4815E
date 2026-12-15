#!/usr/bin/env bash
# Tạo chính sách lưu giữ log trên Wazuh indexer: tự xoá các chỉ mục cảnh báo và archives
# cũ hơn RETENTION_DAYS ngày (mặc định 100 ngày).
#
# Vì sao 100 ngày: TCVN 11930:2017 yêu cầu lưu nhật ký tối thiểu 01 tháng (cấp độ 2)
# và 03 tháng (cấp độ 3). Ba tháng dài nhất là 92 ngày, nên 100 ngày bảo đảm đủ cho cả hai cấp.
#
# Cách dùng (trên máy ảo SIEM, sau khi setup.sh chạy xong):
#   sudo bash retention-policy.sh
#   sudo RETENTION_DAYS=40 bash retention-policy.sh     # ví dụ: chỉ cần đáp ứng cấp độ 2

set -euo pipefail

cd "$(dirname "$(readlink -f "$0")")"

# Mật khẩu của lab nằm trong .env do setup.sh sinh ra.
if [ -f .env ]; then
  set -a
  # shellcheck disable=SC1091
  . ./.env
  set +a
fi

INDEXER_URL="${INDEXER_URL:-https://localhost:9200}"
INDEXER_USER="${INDEXER_USER:-admin}"
INDEXER_PASSWORD="${INDEXER_PASSWORD:-SecretPassword}"
RETENTION_DAYS="${RETENTION_DAYS:-100}"
POLICY_ID="lab-retention-${RETENTION_DAYS}d"

case "$RETENTION_DAYS" in
  ''|*[!0-9]*) echo "RETENTION_DAYS phai la so nguyen duong" >&2; exit 1 ;;
esac

api() { curl -sk -u "${INDEXER_USER}:${INDEXER_PASSWORD}" -H 'Content-Type: application/json' "$@"; }

echo "[retention] Kiem tra ket noi toi indexer ${INDEXER_URL}"
api -o /dev/null --fail "${INDEXER_URL}/" || {
  echo "Khong dang nhap duoc indexer. Kiem tra cum da chay chua (docker compose ps) va mat khau admin trong tep .env." >&2
  exit 1
}

status=$(api -o /dev/null -w '%{http_code}' "${INDEXER_URL}/_plugins/_ism/policies/${POLICY_ID}")
if [ "$status" = 200 ]; then
  echo "[retention] Chinh sach ${POLICY_ID} da ton tai, khong tao lai"
else
  echo "[retention] Tao chinh sach ${POLICY_ID}"
  api -X PUT "${INDEXER_URL}/_plugins/_ism/policies/${POLICY_ID}" -d @- <<EOF
{
  "policy": {
    "description": "Lab: xoa chi muc Wazuh cu hon ${RETENTION_DAYS} ngay (TCVN 11930:2017 - luu nhat ky toi thieu 01 thang o cap do 2, 03 thang o cap do 3)",
    "default_state": "retention_state",
    "states": [
      {
        "name": "retention_state",
        "actions": [],
        "transitions": [
          { "state_name": "delete_state", "conditions": { "min_index_age": "${RETENTION_DAYS}d" } }
        ]
      },
      {
        "name": "delete_state",
        "actions": [
          { "retry": { "count": 3, "backoff": "exponential", "delay": "1m" }, "delete": {} }
        ],
        "transitions": []
      }
    ],
    "ism_template": [
      { "index_patterns": ["wazuh-alerts-*", "wazuh-archives-*"], "priority": 1 }
    ]
  }
}
EOF
  echo
fi

# Chỉ mục tạo SAU khi có chính sách sẽ tự được gắn (nhờ ism_template).
# Các chỉ mục đã có từ trước phải gắn thủ công:
for pattern in 'wazuh-alerts-*' 'wazuh-archives-*'; do
  echo "[retention] Gan chinh sach cho cac chi muc dang co: ${pattern}"
  api -X POST "${INDEXER_URL}/_plugins/_ism/add/${pattern}" -d "{\"policy_id\": \"${POLICY_ID}\"}" || true
  echo
done

echo "[retention] Chinh sach hien tai (luu ket qua nay lam bang chung):"
api "${INDEXER_URL}/_plugins/_ism/policies/${POLICY_ID}?pretty"
echo

echo "[retention] Trang thai ap dung tren tung chi muc (policy_id va state cua moi chi muc):"
api "${INDEXER_URL}/_plugins/_ism/explain/wazuh-*?pretty" || true
echo
