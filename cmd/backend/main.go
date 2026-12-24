// Command backend is the data API that only the Host may call (mTLS + Host token).
package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"bdatlogistics/internal/api"
	"bdatlogistics/internal/auth"
	"bdatlogistics/internal/store"
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	key, err := auth.LoadPublicKeyPEM(env("TOKEN_PUBKEY", "/keys/host-token-pub.pem"))
	if err != nil {
		log.Fatal("TOKEN_PUBKEY: ", err)
	}
	var st store.Store
	if url := os.Getenv("DATABASE_URL"); url != "" {
		st, err = store.NewPostgres(url)
	} else {
		log.Print("DATABASE_URL not set: using the in-memory store")
		st, err = store.NewMemory(env("SEED", "config/seed.json"))
	}
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{
		Addr:              env("ADDR", ":8443"),
		Handler:           api.Backend(st, key),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
	}
	if os.Getenv("INSECURE_DEV") == "1" {
		srv.Addr = env("ADDR", "127.0.0.1:8443")
		log.Printf("INSECURE_DEV: plain HTTP on %s", srv.Addr)
		log.Fatal(srv.ListenAndServe())
	}
	ca, err := os.ReadFile(env("TLS_CLIENT_CA", "/certs/ca.crt"))
	if err != nil {
		log.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		log.Fatal("TLS_CLIENT_CA: no certificate found")
	}
	// The internal CA also signs other machines, so check the client's name.
	allowed := strings.Split(env("HOST_NAMES", "host1.lab.local,host2.lab.local"), ",")
	srv.TLSConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  pool,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) > 0 && slices.ContainsFunc(cs.PeerCertificates[0].DNSNames,
				func(n string) bool { return slices.Contains(allowed, n) }) {
				return nil
			}
			return errors.New("client certificate is not a Host")
		},
	}
	log.Printf("backend listening on %s (mTLS)", srv.Addr)
	log.Fatal(srv.ListenAndServeTLS(env("TLS_CERT", "/certs/backend.crt"), env("TLS_KEY", "/certs/backend.key")))
}
