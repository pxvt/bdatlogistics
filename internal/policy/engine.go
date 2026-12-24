// Package policy evaluates the versioned RBAC/ABAC bundle.
package policy

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"slices"
	"sync"
)

type Operand struct {
	Ref   string `json:"ref,omitempty"`
	Value any    `json:"value,omitempty"`
}

type Cond struct {
	All   []*Cond  `json:"all,omitempty"`
	Any   []*Cond  `json:"any,omitempty"`
	Not   *Cond    `json:"not,omitempty"`
	Left  *Operand `json:"left,omitempty"`
	Op    string   `json:"op,omitempty"`
	Right *Operand `json:"right,omitempty"`
}

type Rule struct {
	ID          string            `json:"id"`
	Effect      string            `json:"effect"`
	Description map[string]string `json:"description"`
	Resources   []string          `json:"resources,omitempty"`
	Actions     []string          `json:"actions,omitempty"`
	MaskFields  []string          `json:"maskFields,omitempty"`
	When        *Cond             `json:"when"`
}

type Bundle struct {
	PolicyVersion int `json:"policyVersion"`
	RBAC          struct {
		BasePermissions []string            `json:"basePermissions"`
		Inherits        map[string][]string `json:"inherits"`
		Permissions     map[string][]string `json:"permissions"`
	} `json:"rbac"`
	Rules []Rule `json:"rules"`
}

type RBAC struct {
	Granted    bool   `json:"granted"`
	Permission string `json:"permission,omitempty"`
}

type Reason struct {
	Code string            `json:"code"`
	Text map[string]string `json:"text"`
}

type Decision struct {
	Effect        string   `json:"effect"`
	PolicyVersion int      `json:"policyVersion"`
	RBAC          RBAC     `json:"rbac"`
	DenyRules     []string `json:"denyRules"`
	MaskFields    []string `json:"maskFields"`
	Reasons       []Reason `json:"reasons"`
}

func (d Decision) Allowed() bool { return d.Effect == "ALLOW" }

type Input struct {
	Subject, Resource, Env map[string]any
	Action                 string
}

// Engine is safe for concurrent use.
type Engine struct {
	mu       sync.RWMutex
	b        Bundle
	version  int
	disabled map[string]bool
}

var validOps = []string{"eq", "neq", "gt", "gte", "lt", "lte", "in", "contains", "notContains", "exists"}

// Load reads a bundle and rejects anything the engine cannot evaluate.
func Load(path string) (*Engine, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	for _, r := range b.Rules {
		if (r.Effect != "deny" && r.Effect != "mask") || !valid(r.When) {
			return nil, fmt.Errorf("policy: invalid rule %q", r.ID)
		}
	}
	return &Engine{b: b, version: b.PolicyVersion, disabled: map[string]bool{}}, nil
}

func valid(c *Cond) bool {
	switch {
	case c == nil:
		return false
	case c.Not != nil:
		return valid(c.Not)
	case len(c.All)+len(c.Any) > 0:
		for _, k := range append(slices.Clone(c.All), c.Any...) {
			if !valid(k) {
				return false
			}
		}
		return true
	}
	return c.Left != nil && slices.Contains(validOps, c.Op) && (c.Op == "exists" || c.Right != nil)
}

// RuleView is one rule plus its runtime state.
type RuleView struct {
	Rule
	Enabled bool `json:"enabled"`
}

func (e *Engine) Snapshot() (int, []RuleView) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]RuleView, len(e.b.Rules))
	for i, r := range e.b.Rules {
		out[i] = RuleView{r, !e.disabled[r.ID]}
	}
	return e.version, out
}

// SetEnabled toggles a rule and bumps the version when the state changes.
func (e *Engine) SetEnabled(id string, on bool) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !slices.ContainsFunc(e.b.Rules, func(r Rule) bool { return r.ID == id }) {
		return false
	}
	if e.disabled[id] == on {
		e.disabled[id] = !on
		e.version++
	}
	return true
}

func (e *Engine) permission(role, typ, action string) string {
	seen := map[string]bool{}
	var perms []string
	var walk func(string)
	walk = func(r string) {
		if seen[r] {
			return
		}
		seen[r] = true
		perms = append(perms, e.b.RBAC.Permissions[r]...)
		for _, p := range e.b.RBAC.Inherits[r] {
			walk(p)
		}
	}
	walk(role)
	perms = append(perms, e.b.RBAC.BasePermissions...)
	for _, want := range []string{typ + ":" + action, typ + ":*", "*:*"} {
		if slices.Contains(perms, want) {
			return want
		}
	}
	return ""
}

var levels = map[string]float64{"public": 1, "internal": 2, "confidential": 3}

// Evaluate applies RBAC and then every enabled rule in bundle order.
func (e *Engine) Evaluate(in Input) Decision {
	e.mu.RLock()
	defer e.mu.RUnlock()

	res := map[string]any{}
	for k, v := range in.Resource {
		res[k] = v
	}
	delete(res, "sensitivityLevel") // derived here, never taken from input
	if s, ok := res["sensitivity"]; ok && s != nil {
		name, _ := s.(string)
		lvl, known := levels[name]
		if !known {
			lvl = 3 // unknown label: treat as most sensitive
		}
		res["sensitivityLevel"] = lvl
	}
	ctx := map[string]map[string]any{"subject": in.Subject, "resource": res, "env": in.Env}
	typ, _ := res["type"].(string)
	role, _ := in.Subject["role"].(string)

	d := Decision{Effect: "ALLOW", PolicyVersion: e.version, DenyRules: []string{}, MaskFields: []string{}, Reasons: []Reason{}}
	if p := e.permission(role, typ, in.Action); p != "" {
		d.RBAC = RBAC{true, p}
	} else {
		d.Effect = "DENY"
		d.Reasons = append(d.Reasons, Reason{"rbac.no-permission", map[string]string{
			"vi": fmt.Sprintf("Vai trò %s không có quyền %s:%s.", role, typ, in.Action),
			"en": fmt.Sprintf("Role %s lacks permission %s:%s.", role, typ, in.Action),
		}})
	}

	var masks []string
	for _, r := range e.b.Rules {
		if e.disabled[r.ID] ||
			(len(r.Resources) > 0 && !slices.Contains(r.Resources, typ)) ||
			(len(r.Actions) > 0 && !slices.Contains(r.Actions, in.Action)) ||
			!match(r.When, ctx) {
			continue
		}
		if r.Effect == "deny" {
			d.Effect = "DENY"
			d.DenyRules = append(d.DenyRules, r.ID)
			d.Reasons = append(d.Reasons, Reason{r.ID, r.Description})
			continue
		}
		for _, f := range r.MaskFields {
			if !slices.Contains(masks, f) {
				masks = append(masks, f)
			}
		}
	}
	if d.Allowed() && masks != nil {
		d.MaskFields = masks
	}
	return d
}

func lookup(o *Operand, ctx map[string]map[string]any) (any, bool) {
	if o == nil {
		return nil, false
	}
	if o.Ref == "" {
		return o.Value, o.Value != nil
	}
	for root, m := range ctx {
		if n := len(root) + 1; len(o.Ref) > n && o.Ref[:n] == root+"." {
			v, ok := m[o.Ref[n:]]
			return v, ok && v != nil
		}
	}
	return nil, false
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

func equal(a, b any) bool {
	if x, ok := num(a); ok {
		y, ok2 := num(b)
		return ok2 && x == y
	}
	return reflect.DeepEqual(a, b)
}

func has(list, v any) (found, isList bool) {
	l, ok := list.([]any)
	if !ok {
		return false, false
	}
	return slices.ContainsFunc(l, func(x any) bool { return equal(x, v) }), true
}

// match returns false whenever an operand is missing (except for "exists").
func match(c *Cond, ctx map[string]map[string]any) bool {
	switch {
	case c.Not != nil:
		return !match(c.Not, ctx)
	case len(c.All) > 0:
		for _, k := range c.All {
			if !match(k, ctx) {
				return false
			}
		}
		return true
	case len(c.Any) > 0:
		return slices.ContainsFunc(c.Any, func(k *Cond) bool { return match(k, ctx) })
	}
	l, lok := lookup(c.Left, ctx)
	if c.Op == "exists" {
		return lok
	}
	r, rok := lookup(c.Right, ctx)
	if !lok || !rok {
		return false
	}
	switch c.Op {
	case "eq":
		return equal(l, r)
	case "neq":
		return !equal(l, r)
	case "in":
		f, _ := has(r, l)
		return f
	case "contains":
		f, _ := has(l, r)
		return f
	case "notContains":
		f, ok := has(l, r)
		return ok && !f
	}
	x, ok1 := num(l)
	y, ok2 := num(r)
	if !ok1 || !ok2 {
		return false
	}
	switch c.Op {
	case "gt":
		return x > y
	case "gte":
		return x >= y
	case "lt":
		return x < y
	case "lte":
		return x <= y
	}
	return false
}
