# wazuh-lab

Lab Wazuh 4.14.11 làm SIEM giám sát tập trung: thu log tập trung, phát hiện brute force SSH, giám sát toàn vẹn file (FIM), có đối chiếu TCVN 11930:2017 cấp độ 2–3.

Toàn bộ phần cài đặt nằm trong repo này và chạy lại được: cụm Wazuh dựng bằng Docker Compose, agent cài bằng script.

## Mô hình

| Máy | Vai trò | IP mặc định (mạng host-only) | Thư mục dùng |
| --- | --- | --- | --- |
| Máy ảo Ubuntu | SIEM của SOC: Wazuh manager, indexer, dashboard | 192.168.56.10 | `siem/` |
| Máy ảo Ubuntu Server | Victim: cài Wazuh agent, chạy dịch vụ SSH | 192.168.56.20 | `victim/` |
| Máy host | Attacker: brute force SSH vào victim | 192.168.56.1 | `attacker/` |

Mỗi máy ảo có hai card mạng: NAT (ra Internet để tải gói khi cài) và host-only (mạng lab). Lưu lượng tấn công chỉ đi trên mạng host-only giữa máy host và máy victim.

Nếu mạng host-only của bạn không phải `192.168.56.0/24`, sửa ba chỗ:

1. `siem/config/wazuh_cluster/wazuh_manager.conf`: hai dòng có chú thích `LAB 2` (`allowed-ips`) và `LAB 3` (`white_list`).
2. Biến `WAZUH_MANAGER` khi chạy script trên máy victim.
3. Biến `LAB_PREFIX` và địa chỉ đích khi chạy `attacker/bruteforce.sh`.

## Yêu cầu

- Máy SIEM: Ubuntu 22.04 trở lên, 4 vCPU, RAM 8 GB, đĩa 50 GB theo khuyến nghị của Wazuh. Mức thấp nhất chạy được cho lab ngắn ngày: 2 vCPU, RAM 6 GB, đĩa trống 30 GB.
- Máy victim: Ubuntu Server 22.04 trở lên, 1 vCPU, RAM 1–2 GB, đã cài `openssh-server`.
- Máy host: Hydra (Linux, macOS, WSL) hoặc Nmap (Windows) cho kịch bản brute force.

## Cài đặt

### 1. Máy SIEM

```bash
git clone <URL repo của nhóm> wazuh-lab
cd wazuh-lab/siem
sudo bash setup.sh
```

Script làm các việc sau, và bỏ qua việc nào đã xong khi chạy lại:

1. Cài Docker (nếu chưa có) và đặt `vm.max_map_count`.
2. Sinh mật khẩu ngẫu nhiên cho lab và lưu vào `siem/.env` (xem mục [Mật khẩu của lab](#mật-khẩu-của-lab)).
3. Sinh chứng chỉ TLS nội bộ.
4. Khởi động ba container và chờ dashboard sẵn sàng.

Cuối cùng script in ra mật khẩu của tài khoản `admin` và **lệnh cài agent đã kèm mật khẩu đăng ký**. Sao chép lệnh đó để dùng ở bước 2.

Tự kiểm tra lab và tạo chính sách lưu log 100 ngày:

```bash
sudo bash smoke-test.sh
sudo bash retention-policy.sh
```

Mở `https://192.168.56.10` từ máy host, đăng nhập bằng `admin` và mật khẩu script đã in. Trình duyệt cảnh báo chứng chỉ tự ký: chọn tiếp tục truy cập.

### 2. Máy victim

```bash
git clone <URL repo của nhóm> wazuh-lab
cd wazuh-lab/victim
sudo WAZUH_MANAGER=192.168.56.10 WAZUH_REGISTRATION_PASSWORD=<mật khẩu đăng ký> bash install-agent.sh
sudo bash prepare-demo.sh
```

`install-agent.sh` cài agent, đăng ký với manager bằng mật khẩu đăng ký và chờ đến khi agent kết nối. Mật khẩu đăng ký là giá trị `WAZUH_ENROLLMENT_PASSWORD` trong `siem/.env` trên máy SIEM; thiếu hoặc sai mật khẩu này thì manager từ chối agent.

`prepare-demo.sh` bật đăng nhập SSH bằng mật khẩu và tạo tài khoản `labuser` cho kịch bản brute force (chỉ dùng trong lab).

### 3. Xem toàn bộ log đã thu trên dashboard (làm một lần)

Sau khi agent đã gửi log được vài phút: menu **Dashboard management > Dashboards Management > Index patterns > Create index pattern**, nhập `wazuh-archives-*`, chọn trường thời gian `timestamp`. Sau đó vào **Explore > Discover** và chọn index pattern `wazuh-archives-*`.

## Mật khẩu của lab

Bản Docker của Wazuh đi kèm mật khẩu mặc định công khai (`admin` / `SecretPassword`, `kibanaserver`, tài khoản API `wazuh-wui`). Ở lần chạy đầu, `setup.sh` thay toàn bộ bằng mật khẩu ngẫu nhiên trước khi cụm khởi động:

| Thành phần | Tài khoản | Biến trong `siem/.env` |
| --- | --- | --- |
| Dashboard và indexer | `admin` | `INDEXER_PASSWORD` |
| Dashboard nối tới indexer | `kibanaserver` | `DASHBOARD_PASSWORD` |
| Wazuh API | `wazuh-wui` | `API_PASSWORD` |
| Đăng ký agent | (không có tài khoản) | `WAZUH_ENROLLMENT_PASSWORD` |

- Xem lại mật khẩu: `sudo cat siem/.env`.
- `siem/.env` và `siem/config/generated/` chỉ nằm trên máy SIEM, đã được loại khỏi Git. Mất hai thứ này thì phải cài lại từ đầu.
- Bốn tài khoản mẫu của indexer (`kibanaro`, `logstash`, `readall`, `snapshotrestore`) bị loại khỏi lab.
- Đổi mật khẩu sau khi cụm đã chạy: cách gọn nhất trong lab là cài lại từ đầu (xem [Dọn dẹp](#dọn-dẹp)), xoá `siem/.env`, chạy lại `setup.sh`, rồi đăng ký lại agent với `REENROLL=yes`. Cách đổi trên cụm đang chạy có trong [tài liệu Wazuh](https://documentation.wazuh.com/4.14/deployment-options/docker/changing-default-password.html).
- Muốn giữ mật khẩu mặc định của bản Docker (không khuyến nghị): `sudo LAB_DEFAULT_PASSWORDS=yes bash setup.sh`.

## Tự kiểm tra

```bash
cd siem && sudo bash smoke-test.sh
```

Script kiểm tra bằng chính cụm đang chạy, không cần agent và không cần tấn công:

| Nhóm | Kiểm tra gì |
| --- | --- |
| A | Ba container và các tiến trình của manager đang chạy |
| B | Các chỗ chỉnh của lab trong cấu hình manager, rule, decoder và mật khẩu đăng ký agent đã được nạp |
| C | Rule và decoder của lab khớp đúng dòng log mẫu (dùng `wazuh-logtest`, không sinh cảnh báo thật) |
| D | Mật khẩu trong `.env` đăng nhập được; mật khẩu mặc định bị từ chối |
| E | Một dòng syslog thử đi hết đường: manager, archives, cảnh báo, chỉ mục trên indexer |
| F | Agent đã kết nối và chính sách lưu giữ đã tạo (chỉ nhắc, không tính là lỗi) |

Kết quả lưu vào `siem/evidence/smoke-test-<ngày-giờ>.txt`, dùng làm bằng chứng được.

## Trình diễn

| Kịch bản | Chạy ở đâu | Lệnh | Rule mong đợi |
| --- | --- | --- | --- |
| 1. Thu log tập trung | victim | `sudo WAZUH_MANAGER=192.168.56.10 bash demo-app-log.sh` | 100301; mọi dòng log có trong `wazuh-archives-*` |
| 2. Brute force SSH | host | `bash bruteforce.sh 192.168.56.20` | 5760, 100100, rồi 651 và 657 (chặn IP, khoá tài khoản), sau 180 giây là 652 và 657 (gỡ chặn, mở khoá) |
| 3. Toàn vẹn file | victim | `sudo bash demo-fim.sh` | 100210 (tạo, sửa, xoá tệp dữ liệu), 100200 (sửa cấu hình SSH) |

Rule gốc 5763 thường không kịp xuất hiện vì IP bị chặn ngay sau rule 100100.

Máy host chạy Windows không có WSL: dùng Nmap thay Hydra.

```powershell
nmap -p 22 --script ssh-brute --script-args userdb=users.txt,passdb=passwords.txt 192.168.56.20
```

Không có công cụ nào: chạy `ssh labuser@192.168.56.20` ba lần liên tiếp, mỗi lần gõ sai mật khẩu ba lần (9 lần sai trong dưới một phút).

Trong 180 giây sau khi rule 100100 sinh cảnh báo:

- IP của máy host bị chặn, nên máy host không kết nối được tới victim. Thao tác trên victim qua cửa sổ console của máy ảo.
- Mật khẩu của `labuser` bị khoá. Kiểm tra trên victim bằng `sudo passwd -S labuser`: cột thứ hai là `L` khi đang khoá, `P` khi đã mở.

Nếu máy victim bị tắt đột ngột trong 180 giây đó, tài khoản có thể vẫn bị khoá sau khi bật lại. Mở bằng `sudo passwd -u labuser`.

## Sửa cấu hình

Mọi cấu hình của lab nằm trong `siem/config/wazuh_cluster/`:

| Tệp | Nội dung |
| --- | --- |
| `wazuh_manager.conf` | Cấu hình manager. Sáu chỗ chỉnh cho lab đánh dấu `LAB 1` đến `LAB 6` |
| `local_rules.xml` | Rule tuỳ chỉnh: 100100 (brute force SSH), 100200 và 100210 (FIM), 100300 và 100301 (log ứng dụng) |
| `local_decoder.xml` | Decoder cho log của ứng dụng mẫu `lab-app` |
| `agent.conf` | Cấu hình tập trung đẩy xuống agent: nguồn log bổ sung, FIM thời gian thực |
| `entrypoint-scripts/10-enable-archives.sh` | Bật chỉ mục hoá archives trong Filebeat |
| `entrypoint-scripts/20-enrollment-password.sh` | Ghi mật khẩu đăng ký agent vào manager |

Sau khi sửa các tệp trên, áp dụng bằng:

```bash
cd siem && sudo bash apply-config.sh
```

Sau khi sửa `docker-compose.yml` hoặc `.env`, áp dụng bằng `sudo docker compose up -d`.

## Thu bằng chứng

```bash
cd siem && sudo bash collect-evidence.sh
```

Kết quả nằm trong `siem/evidence/<ngày-giờ>/`: cấu hình đang chạy, cảnh báo theo từng kịch bản, danh sách agent, kết quả thử mật khẩu mặc định, chính sách lưu giữ. Các tệp này không chứa mật khẩu. Thư mục `evidence/` không được đưa lên Git (xem `.gitignore`); ảnh chụp dashboard phải tự chụp.

## Thêm máy được giám sát

- Máy Linux khác: chép thư mục `victim/` sang và chạy đúng lệnh `install-agent.sh` ở bước 2.
- Máy Windows: trên dashboard vào **Agents management > Summary > Deploy new agent** và làm theo hướng dẫn. Nếu lệnh cài do dashboard sinh ra chưa có tham số `WAZUH_REGISTRATION_PASSWORD`, thêm `WAZUH_REGISTRATION_PASSWORD='<mật khẩu đăng ký>'` vào lệnh.
- Thiết bị không cài được agent (router, firewall): cấu hình thiết bị gửi syslog UDP tới cổng 514 của máy SIEM. Địa chỉ nguồn phải nằm trong `allowed-ips` (chỗ chỉnh `LAB 2`).

## Nâng cấp từ bản trước của repo

Bản trước dùng mật khẩu mặc định và cho agent đăng ký không cần mật khẩu. Sau khi cập nhật repo, chạy lại `sudo bash setup.sh` trên máy SIEM. Script phát hiện dữ liệu cũ và đưa ra hai lựa chọn:

1. Cài lại với mật khẩu riêng (nên dùng): `sudo docker compose down -v`, rồi `sudo bash setup.sh`. Trên máy victim chạy lại lệnh cài agent, thêm `REENROLL=yes`.
2. Giữ dữ liệu và mật khẩu mặc định: `sudo LAB_DEFAULT_PASSWORDS=yes bash setup.sh`. Agent đang chạy không cần đăng ký lại.

## Dọn dẹp

```bash
# Máy victim: hoàn nguyên phần nới lỏng SSH
sudo bash prepare-demo.sh --undo

# Máy SIEM: dừng cụm, giữ dữ liệu
cd siem && sudo docker compose down

# Máy SIEM: dừng cụm và XOÁ toàn bộ dữ liệu (cảnh báo, chỉ mục, khoá agent)
cd siem && sudo docker compose down -v
```

## An toàn

- Chỉ chạy kịch bản tấn công trong mạng host-only của lab. `attacker/bruteforce.sh` từ chối đích nằm ngoài dải `LAB_PREFIX`.
- Tệp mật khẩu và tài khoản trong `attacker/` là chuỗi giả, không phải danh sách mật khẩu thật.
- Không đưa `siem/.env`, `siem/config/generated/` và `siem/config/wazuh_indexer_ssl_certs/` lên Git. Cả ba đã có trong `.gitignore`.
- Chứng chỉ TLS là chứng chỉ tự ký của lab. Không mở cổng của máy SIEM ra ngoài mạng lab.

## Hạn chế còn lại của lab

- Chứng chỉ TLS tự ký, trình duyệt luôn cảnh báo.
- Thời hạn lưu log 01 tháng và 03 tháng chỉ chứng minh được bằng cấu hình chính sách, vì lab không chạy đủ lâu.
- Khoá tài khoản bằng active response là biện pháp phản ứng sau khi phát hiện, và chỉ khoá mật khẩu. Trên hệ thống thật cần cấu hình thêm `pam_faillock` ngay trên máy chủ.
- Tích hợp Grafana và Keycloak chưa được kiểm thử.

## Nguồn gốc và giấy phép

Các tệp trong `siem/` (`docker-compose.yml`, `generate-indexer-certs.yml`, `config/`) lấy từ [wazuh/wazuh-docker](https://github.com/wazuh/wazuh-docker) tag `v4.14.11`, thư mục `single-node/`, giấy phép GPLv2, có chỉnh sửa cho lab. Phần chỉnh sửa được đánh dấu bằng chú thích `LAB`.
