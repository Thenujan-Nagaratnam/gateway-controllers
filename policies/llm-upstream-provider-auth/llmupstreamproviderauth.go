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

// Package llmupstreamproviderauth injects a static api-key credential into one
// specific resilience.failover attempt, scoped by provider identity.
//
// It exists because the platform's generic downstream credential mechanism
// for LlmProxy provider/additionalProviders auth ("set-headers", attached
// per-provider via a CEL ExecutionCondition on request.Metadata['selected_provider']
// — see gateway-controller's proxyUpstreamAuthPolicy) only ever runs once,
// downstream, before Envoy dispatches — it has no way to know which provider
// will actually serve a request that's allowed to retry across providers
// within the same client request. This policy is the per-attempt counterpart:
// gateway-controller attaches one instance per provider referenced in a
// resilience.failover chain, alongside (not instead of) the existing
// downstream attachment, so the ordinary single-provider path is unaffected.
package llmupstreamproviderauth

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
)

const PolicyName = "llm-upstream-provider-auth"

// Compile-time proof this policy participates only in the upstream-attempt
// phase — it has no downstream methods at all, since the existing
// "set-headers"+ExecutionCondition attachment already covers the
// single-provider/model-round-robin case.
var (
	_ policy.Policy                = (*Policy)(nil)
	_ policy.UpstreamRequestPolicy = (*Policy)(nil)
)

// Policy holds one provider's static credential, set once at construction
// from policy params — never refreshed or fetched, unlike oauth2-generator.
type Policy struct {
	header     string
	value      string
	providerID string
}

// GetPolicy is the v1alpha2 factory entry point.
func GetPolicy(_ policy.PolicyMetadata, params map[string]interface{}) (policy.Policy, error) {
	header, err := getRequiredStringParam(params, "header")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", PolicyName, err)
	}
	value, err := getRequiredStringParam(params, "value")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", PolicyName, err)
	}
	providerID, err := getRequiredStringParam(params, "providerId")
	if err != nil {
		return nil, fmt.Errorf("%s: %w", PolicyName, err)
	}
	return &Policy{header: header, value: value, providerID: providerID}, nil
}

// Mode opts into only the upstream-attempt phase — no downstream processing
// at all, so an instance of this policy attached to a chain is a complete
// no-op for every request that never reaches the upstream ext_proc filter
// (i.e. every route without a resilience.failover block).
func (p *Policy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:   policy.HeaderModeSkip,
		RequestBodyMode:     policy.BodyModeSkip,
		ResponseHeaderMode:  policy.HeaderModeSkip,
		ResponseBodyMode:    policy.BodyModeSkip,
		UpstreamRequestMode: policy.BodyModeBuffer,
	}
}

// OnUpstreamRequestBody sets the configured header only when this specific
// attempt's resolved provider (see UpstreamAttemptContext.ResolvedProvider,
// populated by policy-engine's resolveBackend for a resilience.failover-routed
// request) matches this instance's own providerID. An empty ResolvedProvider
// (this attempt was never resolved via a failover chain) or a mismatched one
// is a strict no-op — several instances of this policy, one per provider, can
// safely share the same chain.
func (p *Policy) OnUpstreamRequestBody(_ context.Context, upCtx *policy.UpstreamAttemptContext, _ map[string]interface{}) policy.RequestAction {
	if upCtx.ResolvedProvider == "" || !strings.EqualFold(upCtx.ResolvedProvider, p.providerID) {
		return policy.UpstreamRequestModifications{}
	}

	slog.Debug(PolicyName+": injecting credential for failover attempt",
		"providerId", p.providerID, "header", p.header, "backend", upCtx.Name)

	return policy.UpstreamRequestModifications{
		HeadersToSet: map[string]string{p.header: p.value},
	}
}

// getRequiredStringParam extracts a required, non-empty string parameter, trimmed.
func getRequiredStringParam(params map[string]interface{}, key string) (string, error) {
	raw, ok := params[key]
	if !ok {
		return "", fmt.Errorf("'%s' parameter is required", key)
	}
	str, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("'%s' must be a string", key)
	}
	str = strings.TrimSpace(str)
	if str == "" {
		return "", fmt.Errorf("'%s' cannot be empty", key)
	}
	return str, nil
}
