package api

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"bdatlogistics/internal/auth"
	"bdatlogistics/internal/policy"
	"bdatlogistics/internal/store"
)

type HostConfig struct {
	Store             store.Store
	Policy            *policy.Engine
	Key               *ecdsa.PrivateKey
	UserKeys          map[string]*ecdsa.PublicKey
	CORSOrigin        string
	AllowHourOverride bool
	Now               func() time.Time
}

const (
	sessionTTL = 5 * time.Minute
	sessionMax = 30 * time.Minute // token exp; renew cannot go beyond it
	clockSkew  = time.Minute
	rateLimit  = 300 // requests per client IP per minute
)

var zone = time.FixedZone("ICT", 7*3600)

type posture struct {
	ManagedDevice bool   `json:"managedDevice"`
	DiskEncrypted bool   `json:"diskEncrypted"`
	OSPatched     bool   `json:"osPatched"`
	Network       string `json:"network"`
	MFA           bool   `json:"mfa"`
	HourOverride  *int   `json:"hourOverride"`
}

type session struct {
	expires, max time.Time
}

type host struct {
	HostConfig
	log evidenceLog

	mu                       sync.Mutex
	nonces                   map[string]time.Time
	sessions                 map[string]session
	hits                     map[string]int
	window                   int64
	requests, allowed, deny_ int
}

// Host is the lab stand-in for trustchain-host: the whole API.md contract.
func Host(cfg HostConfig) http.Handler {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	h := &host{HostConfig: cfg, log: evidenceLog{key: cfg.Key},
		nonces: map[string]time.Time{}, sessions: map[string]session{}, hits: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /auth/login", h.login)
	mux.HandleFunc("POST /auth/logout", h.authed(h.logout))
	mux.HandleFunc("POST /auth/renew", h.authed(h.renew))
	for _, p := range resourceRoutes {
		mux.HandleFunc(p, h.authed(h.resource))
	}
	mux.HandleFunc("GET /api/evidence", h.authed(h.admin("evidence", "list")))
	mux.HandleFunc("GET /api/evidence/verify", h.authed(h.admin("evidence", "read")))
	mux.HandleFunc("GET /api/policy", h.authed(h.admin("policy", "list")))
	mux.HandleFunc("PATCH /api/policy/rules/{id}", h.authed(h.admin("policy", "update")))
	mux.HandleFunc("GET /api/users", h.authed(h.admin("user", "list")))
	mux.HandleFunc("PATCH /api/users/{id}", h.authed(h.admin("user", "update")))
	mux.HandleFunc("GET /api/monitor", h.authed(h.admin("monitor", "read")))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.CORSOrigin != "" {
			w.Header().Set("Access-Control-Allow-Origin", cfg.CORSOrigin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Nonce, X-Timestamp, X-Device-Fingerprint, X-Device-Posture")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		if !h.underLimit(r) {
			write(w, 429, Envelope{Code: "RATE_LIMITED", Error: "Too many requests"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		mux.ServeHTTP(w, r)
	})
}

func (h *host) underLimit(r *http.Request) bool {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if w := h.Now().Unix() / 60; w != h.window {
		h.window, h.hits = w, map[string]int{}
	}
	h.hits[ip]++
	h.requests++
	return h.hits[ip] <= rateLimit
}

// fresh rejects stale timestamps and reused nonces.
func (h *host) fresh(nonce string, ts int64) string {
	now := h.Now()
	if d := now.Sub(time.UnixMilli(ts)); d > clockSkew || d < -clockSkew {
		return "STALE_TIMESTAMP"
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for n, exp := range h.nonces { // O(n) sweep: fine for a lab, use Redis TTL later
		if now.After(exp) {
			delete(h.nonces, n)
		}
	}
	if _, used := h.nonces[nonce]; used || len(nonce) < 16 || len(nonce) > 128 {
		return "REPLAY_DETECTED"
	}
	h.nonces[nonce] = now.Add(2 * clockSkew)
	return ""
}

// env derives risk on the server. The weights are a lab assumption.
func (h *host) env(p posture) map[string]any {
	risk := 5
	for _, f := range []struct {
		on     bool
		weight int
	}{{!p.ManagedDevice, 30}, {!p.DiskEncrypted, 20}, {!p.OSPatched, 20}, {p.Network == "public", 25}, {!p.MFA, 25}} {
		if f.on {
			risk += f.weight
		}
	}
	hour := h.Now().In(zone).Hour()
	if h.AllowHourOverride && p.HourOverride != nil {
		hour = *p.HourOverride
	}
	network := p.Network
	if network == "" {
		network = "public"
	}
	return map[string]any{"hour": hour, "network": network, "mfa": p.MFA, "riskScore": min(risk, 100),
		"deviceTrusted": p.ManagedDevice && p.DiskEncrypted && p.OSPatched}
}

func (h *host) record(r *http.Request, sub, device, action string, body []byte, d policy.Decision) string {
	h.mu.Lock()
	if d.Allowed() {
		h.allowed++
	} else {
		h.deny_++
	}
	h.mu.Unlock()
	id, err := h.log.add(Evidence{
		Subject: sum([]byte(sub))[:16], Device: sum([]byte(device))[:16], Resource: r.URL.Path,
		Action: strings.ToUpper(action), Decision: d.Effect, PolicyVersion: d.PolicyVersion,
		RequestHash: sum(append([]byte(r.Method+" "+r.URL.Path+"\n"), body...)),
	})
	if err != nil {
		return ""
	}
	return id
}

func (h *host) login(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	var in struct {
		UserID, Nonce, Fp, Signature string
		Ts                           int64
		Posture                      posture
	}
	if err != nil || json.Unmarshal(body, &in) != nil {
		write(w, 400, Envelope{Code: "BAD_REQUEST", Error: "Invalid body"})
		return
	}
	reject := func(status int, code, msg string) {
		id := h.record(r, in.UserID, in.Fp, "create", nil, policy.Decision{Effect: "DENY"})
		write(w, status, Envelope{Code: code, Error: msg, EvidenceID: id})
	}
	subject, err := h.Store.Subject(r.Context(), in.UserID)
	msg := fmt.Sprintf("%s|%s|%d|%s", in.UserID, in.Nonce, in.Ts, in.Fp)
	if err != nil || !auth.VerifyHex(h.UserKeys[in.UserID], msg, in.Signature) {
		reject(401, "UNKNOWN_IDENTITY", "Identity rejected")
		return
	}
	if code := h.fresh(in.Nonce, in.Ts); code != "" {
		reject(401, code, "Request rejected")
		return
	}
	if subject["revoked"] == true {
		reject(403, "IDENTITY_REVOKED", "Identity revoked")
		return
	}
	env := h.env(in.Posture)
	d := h.Policy.Evaluate(policy.Input{Subject: subject, Resource: store.Record{"type": "session"}, Env: env, Action: "create"})
	evidence := h.record(r, in.UserID, in.Fp, "create", nil, d)
	if !d.Allowed() {
		write(w, 403, Envelope{Code: "POLICY_DENY", Error: "Denied by policy", Decision: &d, EvidenceID: evidence})
		return
	}
	now := h.Now()
	s := session{now.Add(sessionTTL), now.Add(sessionMax)}
	jti := uuid()
	token, err := auth.Issue(h.Key, auth.Claims{Sub: in.UserID, Fp: in.Fp, Jti: jti, Iat: now.Unix(), Exp: s.max.Unix()})
	if err != nil {
		write(w, 500, Envelope{Code: "INTERNAL", Error: "Internal error"})
		return
	}
	h.mu.Lock()
	h.sessions[jti] = s
	h.mu.Unlock()
	delete(subject, "revoked")
	step := func(id, detail string) map[string]any { return map[string]any{"id": id, "ok": true, "detail": detail} }
	write(w, 200, Envelope{
		Session:  map[string]any{"token": token, "expiresAt": s.expires.UnixMilli(), "subject": subject, "riskScore": env["riskScore"]},
		Decision: &d, EvidenceID: evidence, ServerTime: now.UnixMilli(),
		Steps: []any{step("precheck", "rate limit / nonce OK"), step("chain", "no blockchain: local registry"),
			step("policy", "policy_version "+strconv.Itoa(d.PolicyVersion)), step("evidence", evidence[:min(8, len(evidence))]), step("token", "TTL 5 min")},
	})
}

type request struct {
	w       http.ResponseWriter
	r       *http.Request
	claims  auth.Claims
	subject store.Record
	env     map[string]any
	body    []byte
}

func (h *host) authed(next func(*request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		deny := func(status int, code, msg string) { write(w, status, Envelope{Code: code, Error: msg}) }
		c, err := auth.Verify(&h.Key.PublicKey, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), h.Now())
		if errors.Is(err, auth.ErrExpired) {
			deny(401, "TOKEN_EXPIRED", "Token expired")
			return
		}
		h.mu.Lock()
		s, live := h.sessions[c.Jti]
		h.mu.Unlock()
		if err != nil || !live {
			deny(401, "TOKEN_INVALID", "Unknown or revoked token")
			return
		}
		if h.Now().After(s.expires) {
			deny(401, "TOKEN_EXPIRED", "Token expired")
			return
		}
		ts, _ := strconv.ParseInt(r.Header.Get("X-Timestamp"), 10, 64)
		if code := h.fresh(r.Header.Get("X-Nonce"), ts); code != "" {
			deny(401, code, "Request rejected")
			return
		}
		if r.Header.Get("X-Device-Fingerprint") != c.Fp {
			deny(403, "TOKEN_BINDING_MISMATCH", "Token is bound to another device")
			return
		}
		subject, err := h.Store.Subject(r.Context(), c.Sub)
		if err != nil || subject["revoked"] == true {
			deny(403, "IDENTITY_REVOKED", "Identity revoked")
			return
		}
		var p posture // missing or malformed posture means worst case
		if raw, err := base64.StdEncoding.DecodeString(r.Header.Get("X-Device-Posture")); err == nil {
			if json.Unmarshal(raw, &p) != nil {
				p = posture{}
			}
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			deny(400, "BAD_REQUEST", "Body too large")
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next(&request{w, r, c, subject, h.env(p), body})
	}
}

func (h *host) can(q *request) authz {
	return func(action string, res store.Record) policy.Decision {
		return h.Policy.Evaluate(policy.Input{Subject: q.subject, Resource: res, Env: q.env, Action: action})
	}
}

// finish records evidence for the decision and writes the response.
func (h *host) finish(q *request, action string, status int, e Envelope) {
	if e.Decision != nil {
		e.EvidenceID = h.record(q.r, q.claims.Sub, q.claims.Fp, action, q.body, *e.Decision)
	}
	write(q.w, status, e)
}

func (h *host) resource(q *request) {
	r := q.r
	typ, id, op := r.PathValue("type"), r.PathValue("id"), r.PathValue("op")
	if r.URL.Path == "/api/shipment/export" {
		typ, op = "shipment", "export"
	}
	status, e := resources(h.Store, r.Context(), q.subject, h.can(q), r, typ, id, op)
	action := op
	if action == "" {
		action = map[string]string{"GET": "read", "POST": "create", "PATCH": "update", "DELETE": "delete"}[r.Method]
		if r.Method == "GET" && id == "" {
			action = "list"
		}
	}
	h.finish(q, action, status, e)
}

func (h *host) logout(q *request) {
	h.mu.Lock()
	delete(h.sessions, q.claims.Jti)
	h.mu.Unlock()
	write(q.w, 200, Envelope{Data: map[string]any{"ok": true}})
}

func (h *host) renew(q *request) {
	d := h.can(q)("create", store.Record{"type": "session"})
	if !d.Allowed() {
		status, e := errResult(denied(d))
		h.finish(q, "create", status, e)
		return
	}
	h.mu.Lock()
	s, ok := h.sessions[q.claims.Jti]
	if ok {
		s.expires = h.Now().Add(sessionTTL)
		if s.expires.After(s.max) {
			s.expires = s.max
		}
		h.sessions[q.claims.Jti] = s
	}
	h.mu.Unlock()
	if !ok {
		write(q.w, 401, Envelope{Code: "TOKEN_INVALID", Error: "Session ended"})
		return
	}
	h.finish(q, "create", 200, Envelope{Data: map[string]any{"expiresAt": s.expires.UnixMilli()}, Decision: &d})
}

// admin serves evidence, policy, users and monitor.
func (h *host) admin(typ, action string) func(*request) {
	return func(q *request) {
		d := h.can(q)(action, store.Record{"type": typ})
		if !d.Allowed() {
			status, e := errResult(denied(d))
			h.finish(q, action, status, e)
			return
		}
		ctx := store.WithSubject(q.r.Context(), q.subject)
		id := q.r.PathValue("id")
		var data any
		var err error
		switch {
		case typ == "evidence" && strings.HasSuffix(q.r.URL.Path, "/verify"):
			data = h.log.verify()
		case typ == "evidence":
			data = map[string]any{"records": h.log.list(), "batches": []any{}, "blocks": []any{}}
		case typ == "policy":
			if action == "update" {
				var in struct{ Enabled *bool }
				if json.Unmarshal(q.body, &in) != nil || in.Enabled == nil {
					err = bad("enabled (boolean) is required")
				} else if !h.Policy.SetEnabled(id, *in.Enabled) {
					err = store.ErrNotFound
				}
			}
			v, rules := h.Policy.Snapshot()
			d.PolicyVersion = v
			data = map[string]any{"version": v, "rules": rules}
		case typ == "user":
			if action == "update" {
				var in struct{ Revoked *bool }
				if json.Unmarshal(q.body, &in) != nil || in.Revoked == nil {
					err = bad("revoked (boolean) is required")
				} else {
					err = h.Store.SetRevoked(ctx, id, *in.Revoked)
				}
			}
			if err == nil {
				data, err = h.Store.Subjects(ctx)
			}
		case typ == "monitor":
			queued := len(h.log.list())
			h.mu.Lock()
			data = map[string]any{"requests": h.requests, "allowed": h.allowed, "denied": h.deny_,
				"sessions": len(h.sessions), "queueDepth": queued, "chainUp": false}
			h.mu.Unlock()
		}
		if err != nil {
			status, e := errResult(err)
			h.finish(q, action, status, e)
			return
		}
		h.finish(q, action, 200, Envelope{Data: data, Decision: &d})
	}
}
