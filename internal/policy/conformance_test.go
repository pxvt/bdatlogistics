package policy

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestConformance(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/conformance.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		DefaultEnv map[string]any            `json:"defaultEnv"`
		Subjects   map[string]map[string]any `json:"subjects"`
		Cases      []struct {
			ID, Subject, Action string
			Resource, Env       map[string]any
			DisabledRules       []string
			Expect              struct {
				Effect                             string
				RbacGranted                        bool
				DenyRules, ReasonCodes, MaskFields []string
			}
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Cases {
		t.Run(c.ID, func(t *testing.T) {
			e, err := Load("../../config/policy-bundle-v7.json")
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range c.DisabledRules {
				e.SetEnabled(id, false)
			}
			env := map[string]any{}
			for _, m := range []map[string]any{f.DefaultEnv, c.Env} {
				for k, v := range m {
					env[k] = v
				}
			}
			d := e.Evaluate(Input{f.Subjects[c.Subject], c.Resource, env, c.Action})
			var codes []string
			for _, r := range d.Reasons {
				codes = append(codes, r.Code)
			}
			masks, want := slices.Clone(d.MaskFields), slices.Clone(c.Expect.MaskFields)
			slices.Sort(masks)
			slices.Sort(want)
			x := c.Expect
			if d.Effect != x.Effect || d.RBAC.Granted != x.RbacGranted || !slices.Equal(d.DenyRules, x.DenyRules) ||
				!slices.Equal(codes, x.ReasonCodes) || !slices.Equal(masks, want) {
				t.Fatalf("got %+v\nwant %+v", d, x)
			}
		})
	}
}
