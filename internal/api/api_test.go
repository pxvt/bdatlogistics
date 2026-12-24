package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"bdatlogistics/internal/auth"
	"bdatlogistics/internal/policy"
	"bdatlogistics/internal/store"
)

func TestHostFlow(t *testing.T) {
	st, err := store.NewMemory("../../config/seed.json")
	if err != nil {
		t.Fatal(err)
	}
	eng, err := policy.Load("../../config/policy-bundle-v7.json")
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC) // 10:00 in Viet Nam
	users := map[string]*ecdsa.PublicKey{}
	for _, u := range []string{"u-mgr", "u-disp", "u-carrier"} {
		users[u] = &key.PublicKey
	}
	srv := Host(HostConfig{Store: st, Policy: eng, Key: key, UserKeys: users, Now: func() time.Time { return now }})
	good := `{"managedDevice":true,"diskEncrypted":true,"osPatched":true,"network":"corp","mfa":true}`
	n := 0
	call := func(method, path, token, body string) (int, map[string]any) {
		n++
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-Nonce", fmt.Sprintf("%032d", n))
		req.Header.Set("X-Timestamp", fmt.Sprint(now.UnixMilli()))
		req.Header.Set("X-Device-Fingerprint", "fp1")
		req.Header.Set("X-Device-Posture", base64.StdEncoding.EncodeToString([]byte(good)))
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		out := map[string]any{}
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	login := func(user string) string {
		nonce := "abcdefabcdefabcd-" + user
		sig, _ := auth.Sign(key, []byte(fmt.Sprintf("%s|%s|%d|fp1", user, nonce, now.UnixMilli())))
		body := fmt.Sprintf(`{"userId":%q,"nonce":%q,"ts":%d,"fp":"fp1","signature":%q,"posture":%s}`,
			user, nonce, now.UnixMilli(), hex.EncodeToString(sig), good)
		code, out := call("POST", "/auth/login", "", body)
		if code != http.StatusOK {
			t.Fatalf("login %s: %d %v", user, code, out)
		}
		if again, _ := call("POST", "/auth/login", "", body); again != 401 {
			t.Fatalf("replayed login accepted: %d", again)
		}
		return out["session"].(map[string]any)["token"].(string)
	}
	mgr, disp, carrier := login("u-mgr"), login("u-disp"), login("u-carrier")

	expect := func(want int, method, path, token, body string) map[string]any {
		t.Helper()
		code, out := call(method, path, token, body)
		if code != want {
			t.Fatalf("%s %s: got %d want %d: %v", method, path, code, want, out)
		}
		return out
	}
	list := expect(200, "GET", "/api/shipment", disp, "")
	if row := list["data"].([]any)[0].(map[string]any); row["costUSD"] != nil {
		t.Fatal("costUSD not masked")
	}
	expect(403, "POST", "/api/order/PO-1001/approve", mgr, "") // own order
	expect(200, "POST", "/api/order/PO-1002/approve", mgr, "")
	expect(409, "POST", "/api/order/PO-1002/approve", mgr, "")
	expect(409, "PATCH", "/api/order/PO-1007", mgr, `{"status":"APPROVED"}`)
	expect(400, "POST", "/api/order", mgr, `{"warehouseId":"WH-HCM","valueUSD":"999999999"}`)
	expect(403, "PATCH", "/api/shipment/SHP-2401", carrier, `{"valueUSD":1}`)
	expect(404, "GET", "/api/shipment/SHP-9999", mgr, "")
	expect(403, "GET", "/api/users", disp, "")
}
