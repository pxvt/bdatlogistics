// Package api implements the HTTP contract in API.md.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"slices"

	"bdatlogistics/internal/policy"
	"bdatlogistics/internal/store"
)

type Envelope struct {
	Data       any              `json:"data,omitempty"`
	Hidden     int              `json:"hidden,omitempty"`
	Decision   *policy.Decision `json:"decision,omitempty"`
	EvidenceID string           `json:"evidenceId,omitempty"`
	Code       string           `json:"code,omitempty"`
	Error      string           `json:"error,omitempty"`
	Session    any              `json:"session,omitempty"`
	Steps      any              `json:"steps,omitempty"`
	ServerTime int64            `json:"serverTime,omitempty"`
}

const maxBody = 1 << 20

func write(w http.ResponseWriter, status int, e Envelope) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(e)
}

func fail(status int, code, msg string) (int, Envelope) {
	return status, Envelope{Code: code, Error: msg}
}

type apiError struct {
	status    int
	code, msg string
	decision  *policy.Decision
}

func (e *apiError) Error() string { return e.msg }

func denied(d policy.Decision) *apiError {
	return &apiError{http.StatusForbidden, "POLICY_DENY", "Denied by policy", &d}
}

func bad(msg string) *apiError { return &apiError{status: 400, code: "BAD_REQUEST", msg: msg} }

func errResult(err error) (int, Envelope) {
	var a *apiError
	switch {
	case errors.As(err, &a):
		return a.status, Envelope{Code: a.code, Error: a.msg, Decision: a.decision}
	case errors.Is(err, store.ErrNotFound):
		return fail(404, "NOT_FOUND", "Not found")
	}
	log.Printf("internal error: %v", err)
	return fail(500, "INTERNAL", "Internal error")
}

// authz decides on one action against one resource (which carries "type").
type authz func(action string, res store.Record) policy.Decision

func typed(typ string, r store.Record) store.Record {
	c := maps.Clone(r)
	if c == nil {
		c = store.Record{}
	}
	c["type"] = typ
	return c
}

func masked(r store.Record, fields []string) store.Record {
	c := maps.Clone(r)
	var hit []string
	for _, f := range fields {
		if _, ok := c[f]; ok {
			c[f] = nil
			hit = append(hit, f)
		}
	}
	if hit != nil {
		c["_masked"] = hit
	}
	return c
}

// readBody decodes a JSON object and checks the types that policy rules rely on.
// A string where a number is expected would otherwise slip past a rule.
func readBody(body io.Reader) (store.Record, error) {
	var in store.Record
	if err := json.NewDecoder(io.LimitReader(body, maxBody)).Decode(&in); err != nil || in == nil {
		return nil, bad("Body must be a JSON object")
	}
	for k, v := range in {
		ok := true
		switch k {
		case "valueUSD", "costUSD", "contractValueUSD", "qty", "reorderPoint":
			n, isNum := v.(float64)
			ok = isNum && n >= 0
		case "hazmat":
			_, ok = v.(bool)
		case "warehouseId", "partnerOrg", "status":
			s, isStr := v.(string)
			ok = isStr && s != ""
		case "sensitivity":
			ok = v == "public" || v == "internal" || v == "confidential"
		}
		if !ok {
			return nil, bad("Invalid value for " + k)
		}
	}
	delete(in, "id")
	delete(in, "type")
	delete(in, "_masked")
	return in, nil
}

func resources(st store.Store, ctx context.Context, subject store.Record, can authz, r *http.Request, typ, id, op string) (int, Envelope) {
	ctx = store.WithSubject(ctx, subject)
	if _, ok := store.Prefixes[typ]; !ok {
		return fail(404, "NOT_FOUND", "Not found")
	}
	switch {
	case r.Method == "GET" && id == "":
		action := "list"
		if op == "export" {
			action = "export"
		}
		d := can(action, typed(typ, nil))
		if !d.Allowed() {
			return errResult(denied(d))
		}
		rows, err := st.List(ctx, typ)
		if err != nil {
			return errResult(err)
		}
		out, hidden := []store.Record{}, 0
		for _, row := range rows {
			rd := can(action, typed(typ, row))
			if !rd.Allowed() {
				hidden++
				continue
			}
			out = append(out, masked(row, rd.MaskFields))
		}
		return 200, Envelope{Data: out, Hidden: hidden, Decision: &d}

	case r.Method == "GET":
		row, err := st.Get(ctx, typ, id)
		if errors.Is(err, store.ErrNotFound) {
			if d := can("read", typed(typ, nil)); !d.Allowed() {
				return errResult(denied(d))
			}
		}
		if err != nil {
			return errResult(err)
		}
		d := can("read", typed(typ, row))
		if !d.Allowed() {
			return errResult(denied(d))
		}
		return 200, Envelope{Data: masked(row, d.MaskFields), Decision: &d}

	case r.Method == "POST" && id == "":
		return create(st, ctx, subject, can, r, typ)
	}

	// Everything below changes one existing row, atomically.
	action := map[string]string{"PATCH": "update", "DELETE": "delete", "POST": op}[r.Method]
	if (action == "approve" && typ != "order") || (action == "dispatch" && typ != "shipment") ||
		(r.Method == "POST" && action != "approve" && action != "dispatch") {
		return fail(404, "NOT_FOUND", "Not found")
	}
	var patch store.Record
	if action == "update" {
		var err error
		if patch, err = readBody(r.Body); err != nil {
			return errResult(err)
		}
	}
	var d policy.Decision
	next, err := st.Mutate(ctx, typ, id, func(old store.Record) (store.Record, error) {
		if d = can(action, typed(typ, old)); !d.Allowed() {
			return nil, denied(d)
		}
		conflict := &apiError{status: 409, code: "INVALID_STATE", msg: "Action not allowed in the current state"}
		switch action {
		case "delete":
			return nil, nil
		case "approve":
			if old["status"] != "PENDING_APPROVAL" || old["valueUSD"] == nil {
				return nil, conflict
			}
			old["status"], old["approvedBy"] = "APPROVED", subject["id"]
			return old, nil
		case "dispatch":
			if old["status"] != "PLANNED" {
				return nil, conflict
			}
			old["status"] = "IN_TRANSIT"
			return old, nil
		}
		next := maps.Clone(old)
		for k, v := range patch {
			if slices.Contains(d.MaskFields, k) {
				return nil, &apiError{status: 403, code: "FIELD_MASKED", msg: "Cannot write a hidden field: " + k}
			}
			if k == "createdBy" || k == "approvedBy" || k == "sensitivity" {
				return nil, bad(k + " cannot be changed")
			}
			next[k] = v
		}
		// PATCH must not bypass the approve and dispatch checks.
		if typ == "order" && (old["status"] == "APPROVED" || next["status"] == "APPROVED") {
			return nil, conflict
		}
		if typ == "shipment" && old["status"] == "PLANNED" && next["status"] != "PLANNED" && next["status"] != "CANCELLED" {
			return nil, conflict
		}
		// The result must also be in scope, e.g. no moving a row to another warehouse.
		if after := can(action, typed(typ, next)); !after.Allowed() {
			return nil, denied(after)
		}
		return next, nil
	})
	if err != nil {
		status, e := errResult(err)
		if e.Decision == nil && d.Effect != "" {
			e.Decision = &d
		}
		return status, e
	}
	if next == nil {
		return 200, Envelope{Data: map[string]any{"id": id}, Decision: &d}
	}
	return 200, Envelope{Data: masked(next, d.MaskFields), Decision: &d}
}

func create(st store.Store, ctx context.Context, subject store.Record, can authz, r *http.Request, typ string) (int, Envelope) {
	in, err := readBody(r.Body)
	if err != nil {
		return errResult(err)
	}
	delete(in, "approvedBy")
	in["createdBy"] = subject["id"]
	if in["sensitivity"] == nil {
		in["sensitivity"] = "internal"
	}
	if in["partnerOrg"] == nil {
		in["partnerOrg"] = subject["org"]
	}
	if typ != "supplier" && in["warehouseId"] == nil {
		return errResult(bad("warehouseId is required"))
	}
	switch typ {
	case "order":
		if in["valueUSD"] == nil {
			return errResult(bad("valueUSD is required"))
		}
		if in["status"] != "DRAFT" {
			in["status"] = "PENDING_APPROVAL"
		}
	case "shipment":
		in["status"] = "PLANNED"
	}
	d := can("create", typed(typ, in))
	if !d.Allowed() {
		return errResult(denied(d))
	}
	row, err := st.Create(ctx, typ, in)
	if err != nil {
		return errResult(err)
	}
	return 201, Envelope{Data: masked(row, d.MaskFields), Decision: &d}
}
