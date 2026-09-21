/*
 * Copyright (c) 2026, WSO2 LLC. (https://www.wso2.com).
 *
 * WSO2 LLC. licenses this file to you under the Apache License,
 * Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package llmupstreamproviderauth

import (
	"context"
	"testing"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

func TestGetPolicy_RequiresHeaderValueAndProviderID(t *testing.T) {
	cases := []struct {
		name   string
		params map[string]interface{}
	}{
		{"missing header", map[string]interface{}{"value": "v", "providerId": "p"}},
		{"missing value", map[string]interface{}{"header": "x-api-key", "providerId": "p"}},
		{"missing providerId", map[string]interface{}{"header": "x-api-key", "value": "v"}},
		{"empty header", map[string]interface{}{"header": "  ", "value": "v", "providerId": "p"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := GetPolicy(policy.PolicyMetadata{}, c.params); err == nil {
				t.Fatal("expected an error, got nil")
			}
		})
	}

	if _, err := GetPolicy(policy.PolicyMetadata{}, map[string]interface{}{
		"header": "x-api-key", "value": "sk-ant-123", "providerId": "anthropic-upstream",
	}); err != nil {
		t.Fatalf("unexpected error for valid params: %v", err)
	}
}

func newAttemptCtx(resolvedProvider string) *policy.UpstreamAttemptContext {
	return &policy.UpstreamAttemptContext{
		SharedContext:          &policy.SharedContext{Metadata: map[string]interface{}{}},
		UpstreamRequestContext: &policy.UpstreamRequestContext{Name: "anthropic-upstream-cluster", URL: "https://api.anthropic.com"},
		ResolvedProvider:       resolvedProvider,
		Body:                   &policy.Body{},
	}
}

func TestOnUpstreamRequestBody_SetsHeaderWhenProviderMatches(t *testing.T) {
	p := &Policy{header: "x-api-key", value: "sk-ant-123", providerID: "anthropic-upstream"}

	action := p.OnUpstreamRequestBody(context.Background(), newAttemptCtx("anthropic-upstream"), nil)

	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected UpstreamRequestModifications, got %T", action)
	}
	if got := mods.HeadersToSet["x-api-key"]; got != "sk-ant-123" {
		t.Errorf("expected header set, got %q", got)
	}
}

func TestOnUpstreamRequestBody_CaseInsensitiveProviderMatch(t *testing.T) {
	p := &Policy{header: "x-api-key", value: "sk-ant-123", providerID: "Anthropic-Upstream"}

	action := p.OnUpstreamRequestBody(context.Background(), newAttemptCtx("anthropic-upstream"), nil)

	mods := action.(policy.UpstreamRequestModifications)
	if mods.HeadersToSet["x-api-key"] != "sk-ant-123" {
		t.Errorf("expected case-insensitive provider match to still set the header")
	}
}

func TestOnUpstreamRequestBody_NoopWhenProviderDoesNotMatch(t *testing.T) {
	p := &Policy{header: "x-api-key", value: "sk-ant-123", providerID: "anthropic-upstream"}

	action := p.OnUpstreamRequestBody(context.Background(), newAttemptCtx("openai-provider"), nil)

	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected UpstreamRequestModifications, got %T", action)
	}
	if mods.HeadersToSet != nil {
		t.Errorf("expected a no-op action, got %+v", mods)
	}
}

func TestOnUpstreamRequestBody_NoopWhenResolvedProviderEmpty(t *testing.T) {
	p := &Policy{header: "x-api-key", value: "sk-ant-123", providerID: "anthropic-upstream"}

	action := p.OnUpstreamRequestBody(context.Background(), newAttemptCtx(""), nil)

	mods, ok := action.(policy.UpstreamRequestModifications)
	if !ok {
		t.Fatalf("expected UpstreamRequestModifications, got %T", action)
	}
	if mods.HeadersToSet != nil {
		t.Errorf("expected a no-op action for an empty ResolvedProvider, got %+v", mods)
	}
}

func TestMode_OnlyUpstreamRequestPhaseEnabled(t *testing.T) {
	p := &Policy{}
	mode := p.Mode()

	if mode.UpstreamRequestMode != policy.BodyModeBuffer {
		t.Error("expected UpstreamRequestMode to opt into the upstream-attempt phase")
	}
	if mode.RequestHeaderMode != policy.HeaderModeSkip || mode.RequestBodyMode != policy.BodyModeSkip {
		t.Error("expected no downstream request-phase processing at all")
	}
	if mode.ResponseHeaderMode != policy.HeaderModeSkip || mode.ResponseBodyMode != policy.BodyModeSkip {
		t.Error("expected no downstream response-phase processing at all")
	}
}
