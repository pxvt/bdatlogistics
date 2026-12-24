// Command devhost serves the full API.md contract for the lab and the front-end.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log"
	"net/http"
	"os"
	"time"

	"bdatlogistics/internal/api"
	"bdatlogistics/internal/auth"
	"bdatlogistics/internal/policy"
	"bdatlogistics/internal/store"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func main() {
	var raw map[string]string
	if err := json.Unmarshal(must(os.ReadFile(env("USER_KEYS", "config/user-keys.json"))), &raw); err != nil {
		log.Fatal(err)
	}
	keys := map[string]*ecdsa.PublicKey{}
	for id, h := range raw {
		keys[id] = must(auth.ParsePublicKey(h))
	}
	// Ephemeral token key: every restart ends all sessions.
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	if out := os.Getenv("TOKEN_PUBKEY_OUT"); out != "" {
		der := must(x509.MarshalPKIXPublicKey(&key.PublicKey))
		if err := os.WriteFile(out, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o644); err != nil {
			log.Fatal(err)
		}
	}
	srv := &http.Server{
		Addr:              env("ADDR", "127.0.0.1:8080"),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		Handler: api.Host(api.HostConfig{
			Store:             must(store.NewMemory(env("SEED", "config/seed.json"))),
			Policy:            must(policy.Load(env("POLICY_BUNDLE", "config/policy-bundle-v7.json"))),
			Key:               key,
			UserKeys:          keys,
			CORSOrigin:        env("CORS_ORIGIN", "http://localhost:5173"),
			AllowHourOverride: os.Getenv("ALLOW_HOUR_OVERRIDE") == "1",
		}),
	}
	log.Printf("devhost (lab only) listening on %s", srv.Addr)
	if cert := os.Getenv("TLS_CERT"); cert != "" {
		log.Fatal(srv.ListenAndServeTLS(cert, os.Getenv("TLS_KEY")))
	}
	log.Fatal(srv.ListenAndServe())
}
