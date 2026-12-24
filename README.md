# bdatlogistics (trustchain-backend)

**Trạng thái: mã nguồn CHƯA được biên dịch hay chạy test** (môi trường soạn không có Go).
Chạy trước tiên: `go vet ./... && go test ./...` (Go 1.23+, không cần thư viện ngoài).

## Hai chương trình
| | Vai trò | Theo tài liệu |
|---|---|---|
| `cmd/backend` | API dữ liệu; chỉ Host gọi (mTLS + token Host, xác minh offline) | GBUILD mục 7 |
| `cmd/devhost` | Giả lập Host: đăng nhập, RBAC/ABAC, evidence, toàn bộ API.md | GBUILD mục 8 (sau này thay bằng `trustchain-host`) |

`cmd/backend` **không tự đánh giá policy**: Host quyết định, PostgreSQL RLS là lớp chặn thứ hai.

## Chạy thử với front-end
1. Ghi public key của từng user vào `config/user-keys.json`: `{"u-mgr":"04<x 64 hex><y 64 hex>"}`.
2. `make run`, trỏ front-end tới `http://localhost:8080`.

## PostgreSQL
    make deps
    psql "$ADMIN_URL" -f migrations/001_init.up.sql
    psql "$ADMIN_URL" -f deploy/seed-lab.sql
    psql "$ADMIN_URL" -c "CREATE USER app LOGIN PASSWORD '...' IN ROLE app_user"

## Giả định cần bạn xác nhận
- Công thức riskScore (tài liệu không có): 5 + thiết bị không quản lý 30, chưa mã hoá 20, chưa vá 20, mạng public 25, không MFA 25; tối đa 100.
- Giờ tính theo UTC+7. Phiên 5 phút, gia hạn tối đa 30 phút (claim `exp` của token là 30 phút).
- Claim token: `sub, fp, jti, iat, exp`.
- Seed: costUSD, valueUSD, vehicle, supplier là dữ liệu bịa để thử.
- Luật trạng thái: duyệt chỉ từ PENDING_APPROVAL, điều phối chỉ từ PLANNED; PATCH không được đi vòng.

## Lưu ý về policy v7
`abac.off-hours-writes` áp cho action `create` trên mọi resource, gồm cả `session`:
người không on-call **không đăng nhập/gia hạn được từ 22:00 đến 06:00**.
Posture do client tự khai và không được ký, nên chưa đáng tin cho môi trường thật.

## Chưa làm
Blockchain (Identity/Revocation/Evidence on-chain), Redis, gRPC/proto, circuit breaker và load shedding,
CI. Evidence chỉ là chuỗi hash có ký, lưu trong bộ nhớ, trạng thái luôn `queued`.
