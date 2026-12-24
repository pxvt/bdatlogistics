package api

import (
	"crypto/ecdsa"
	"errors"
	"net/http"
	"strings"
	"time"

	"bdatlogistics/internal/auth"
	"bdatlogistics/internal/policy"
	"bdatlogistics/internal/store"
)

// Backend serves business data to the Host. It verifies the Host token offline
// and leaves policy decisions to the Host.
func Backend(st store.Store, hostKey *ecdsa.PublicKey) http.Handler {
	mux := http.NewServeMux()
	handle := func(w http.ResponseWriter, r *http.Request) {
		c, err := auth.Verify(hostKey, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), time.Now())
		if errors.Is(err, auth.ErrExpired) {
			write(w, 401, Envelope{Code: "TOKEN_EXPIRED", Error: "Token expired"})
			return
		}
		if err != nil {
			write(w, 401, Envelope{Code: "TOKEN_INVALID", Error: "Invalid token"})
			return
		}
		subject, err := st.Subject(r.Context(), c.Sub)
		if err != nil || subject["revoked"] == true {
			write(w, 403, Envelope{Code: "IDENTITY_REVOKED", Error: "Identity rejected"})
			return
		}
		allow := func(string, store.Record) policy.Decision { return policy.Decision{Effect: "ALLOW"} }
		op := r.PathValue("op")
		if r.URL.Path == "/api/shipment/export" {
			op = "export"
		}
		typ := r.PathValue("type")
		if op == "export" {
			typ = "shipment"
		}
		status, e := resources(st, r.Context(), subject, allow, r, typ, r.PathValue("id"), op)
		e.Decision = nil
		write(w, status, e)
	}
	for _, p := range resourceRoutes {
		mux.HandleFunc(p, handle)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	return mux
}

var resourceRoutes = []string{
	"GET /api/shipment/export", "GET /api/{type}", "GET /api/{type}/{id}", "POST /api/{type}",
	"PATCH /api/{type}/{id}", "DELETE /api/{type}/{id}", "POST /api/{type}/{id}/{op}",
}
