/*
 *  Copyright (c) 2026, WSO2 LLC. (http://www.wso2.org) All Rights Reserved.
 *
 *  Licensed under the Apache License, Version 2.0 (the "License");
 *  you may not use this file except in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 *
 */

package openaierrorformat

import (
	"context"
	"encoding/json"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

// faultCase describes the error a fault policy is handed.
type faultCase struct {
	kind      policy.APIKind
	source    string
	policy    string
	status    int
	headers   map[string][]string
	body      []byte
	fault     *policy.FaultDetails
	committed bool
}

func newFaultContext(c faultCase) *policy.FaultContext {
	fc := &policy.FaultContext{
		SharedContext:     &policy.SharedContext{APIKind: c.kind},
		ResponseHeaders:   policy.NewHeaders(c.headers),
		ResponseStatus:    c.status,
		Source:            c.source,
		Policy:            c.policy,
		Fault:             c.fault,
		ResponseCommitted: c.committed,
		RouteKey:          "test-route",
	}
	if c.body != nil {
		fc.ResponseBody = &policy.Body{Content: c.body, EndOfStream: true, Present: true}
	}
	return fc
}

func mustPolicy(t *testing.T, params map[string]interface{}) *Policy {
	t.Helper()
	p, err := newPolicy(params)
	if err != nil {
		t.Fatalf("newPolicy: %v", err)
	}
	return p
}

func run(t *testing.T, p *Policy, c faultCase) *policy.FaultResponse {
	t.Helper()
	return p.OnFault(context.Background(), newFaultContext(c), nil)
}

// decodeEnvelope parses a written body and asserts the envelope's fixed shape.
func decodeEnvelope(t *testing.T, body []byte) map[string]interface{} {
	t.Helper()
	var top map[string]interface{}
	if err := json.Unmarshal(body, &top); err != nil {
		t.Fatalf("body is not JSON: %v (%s)", err, body)
	}
	if len(top) != 1 {
		t.Fatalf("envelope must have exactly one top-level key, got %v", top)
	}
	inner, ok := top["error"].(map[string]interface{})
	if !ok {
		t.Fatalf("envelope must hold an 'error' object, got %s", body)
	}
	if v, present := inner["param"]; !present || v != nil {
		t.Fatalf("error.param must be present and null, got %v", inner["param"])
	}
	if _, present := inner["code"]; !present {
		t.Fatalf("error.code must be present (string or null): %s", body)
	}
	if m, _ := inner["message"].(string); m == "" {
		t.Fatalf("error.message must be a non-empty string: %s", body)
	}
	return inner
}

func TestGetPolicy_Params(t *testing.T) {
	cases := []struct {
		name    string
		params  map[string]interface{}
		want    int
		wantErr bool
	}{
		{"nil params use the default", nil, defaultMaxInspectBytes, false},
		{"empty fault block uses the default", map[string]interface{}{"fault": map[string]interface{}{}}, defaultMaxInspectBytes, false},
		{"zero disables inspection", map[string]interface{}{"fault": map[string]interface{}{"maxInspectBytes": 0}}, 0, false},
		{"json number", map[string]interface{}{"fault": map[string]interface{}{"maxInspectBytes": float64(1024)}}, 1024, false},
		{"negative is rejected", map[string]interface{}{"fault": map[string]interface{}{"maxInspectBytes": -1}}, 0, true},
		{"fraction is rejected", map[string]interface{}{"fault": map[string]interface{}{"maxInspectBytes": 1.5}}, 0, true},
		{"string is rejected", map[string]interface{}{"fault": map[string]interface{}{"maxInspectBytes": "10"}}, 0, true},
		{"non-object fault block is rejected", map[string]interface{}{"fault": "x"}, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := GetPolicy(policy.PolicyMetadata{}, tc.params)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if p := got.(*Policy); p.maxInspectBytes != tc.want {
				t.Fatalf("maxInspectBytes = %d, want %d", p.maxInspectBytes, tc.want)
			}
		})
	}
}

func TestMode_SkipsEveryPhase(t *testing.T) {
	m := mustPolicy(t, nil).Mode()
	if m.RequestHeaderMode != policy.HeaderModeSkip || m.ResponseHeaderMode != policy.HeaderModeSkip ||
		m.RequestBodyMode != policy.BodyModeSkip || m.ResponseBodyMode != policy.BodyModeSkip {
		t.Fatalf("every phase must be SKIP, got %+v", m)
	}
}

func TestOnFault_NilContext(t *testing.T) {
	if got := mustPolicy(t, nil).OnFault(context.Background(), nil, nil); got != nil {
		t.Fatalf("nil context must change nothing, got %+v", got)
	}
}

func TestOnFault_RecoversFromPanic(t *testing.T) {
	// A FaultContext with no SharedContext makes the APIKind read panic.
	fc := &policy.FaultContext{ResponseStatus: 422, Source: policy.FaultSourceGateway}
	if got := mustPolicy(t, nil).OnFault(context.Background(), fc, nil); got != nil {
		t.Fatalf("a panic must leave the original error untouched, got %+v", got)
	}
}

// The behaviour itself is tested in sdk/core/utils/openaierror. These check that the policy
// reaches it, with its configured limit.
func TestOnFault_DelegatesToTheSharedFormatter(t *testing.T) {
	c := faultCase{
		kind: policy.APIKindLlmProvider, source: policy.FaultSourceGateway, policy: "word-count-guardrail",
		status: 422, body: []byte(`{"message":"Too many words"}`),
	}
	resp := run(t, mustPolicy(t, nil), c)
	if resp == nil {
		t.Fatalf("expected the envelope")
	}
	if e := decodeEnvelope(t, resp.Body); e["message"] != "Too many words" || e["type"] != "invalid_request_error" {
		t.Fatalf("unexpected envelope %s", resp.Body)
	}

	// maxInspectBytes reaches the formatter: 0 disables message recovery.
	zero := mustPolicy(t, map[string]interface{}{"fault": map[string]interface{}{"maxInspectBytes": 0}})
	if e := decodeEnvelope(t, run(t, zero, c).Body); e["message"] != "Unprocessable Entity" {
		t.Fatalf("maxInspectBytes 0 must disable recovery, got %v", e["message"])
	}

	// Non-LLM kinds and backend errors are left alone.
	rest := c
	rest.kind = policy.APIKindRestApi
	if run(t, mustPolicy(t, nil), rest) != nil {
		t.Fatalf("a RestApi error must be left alone")
	}
	backend := c
	backend.source = policy.FaultSourceBackend
	if run(t, mustPolicy(t, nil), backend) != nil {
		t.Fatalf("a backend error must pass through")
	}
}
