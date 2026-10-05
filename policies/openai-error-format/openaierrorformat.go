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

// Package openaierrorformat is a fault policy that returns the gateway-produced errors of
// an LlmProvider or LlmProxy API in the OpenAI error envelope, so OpenAI SDK clients can
// parse them. It runs only on the fault path and changes nothing on a successful request.
//
// The formatting is sdk/core/utils/openaierror, shared with the gateway-wide
// wso2_apip_sys_llm_openai_errors system policy so the two cannot drift. This package only
// parses the policy's parameters and guards the call.
package openaierrorformat

import (
	"context"
	"fmt"
	"log/slog"
	"math"

	policy "github.com/wso2/api-platform/sdk/core/policy/v1alpha2"
	"github.com/wso2/api-platform/sdk/core/utils/openaierror"
)

const (
	policyName = "openai-error-format"

	// defaultMaxInspectBytes bounds how much of an error body is parsed to recover the
	// rejecting policy's message.
	defaultMaxInspectBytes = openaierror.DefaultMaxInspectBytes
)

// Policy renders gateway-produced errors on LLM APIs in the OpenAI error envelope.
type Policy struct {
	maxInspectBytes int
}

var _ policy.FaultPolicy = (*Policy)(nil)

// GetPolicy creates a policy instance from its parameters.
func GetPolicy(
	metadata policy.PolicyMetadata,
	params map[string]interface{},
) (policy.Policy, error) {
	return newPolicy(params)
}

// Mode skips every request and response phase: the policy only runs through OnFault, so
// it adds no work to a successful request.
func (p *Policy) Mode() policy.ProcessingMode {
	return policy.ProcessingMode{
		RequestHeaderMode:  policy.HeaderModeSkip,
		RequestBodyMode:    policy.BodyModeSkip,
		ResponseHeaderMode: policy.HeaderModeSkip,
		ResponseBodyMode:   policy.BodyModeSkip,
	}
}

func newPolicy(params map[string]interface{}) (*Policy, error) {
	p := &Policy{maxInspectBytes: defaultMaxInspectBytes}

	rawFault, ok := params["fault"]
	if !ok || rawFault == nil {
		return p, nil
	}
	faultParams, ok := rawFault.(map[string]interface{})
	if !ok {
		return nil, fmt.Errorf("'fault' must be an object")
	}

	if raw, ok := faultParams["maxInspectBytes"]; ok && raw != nil {
		n, err := toNonNegativeInt(raw)
		if err != nil {
			return nil, fmt.Errorf("'fault.maxInspectBytes' %w", err)
		}
		p.maxInspectBytes = n
	}
	return p, nil
}

func toNonNegativeInt(v interface{}) (int, error) {
	var n float64
	switch t := v.(type) {
	case int:
		n = float64(t)
	case int64:
		n = float64(t)
	case float64:
		n = t
	default:
		return 0, fmt.Errorf("must be an integer")
	}
	if n != math.Trunc(n) || n > math.MaxInt32 {
		return 0, fmt.Errorf("must be an integer")
	}
	if n < 0 {
		return 0, fmt.Errorf("must be >= 0")
	}
	return int(n), nil
}

// OnFault replaces a gateway-produced error body on an LLM API with the OpenAI envelope.
// Returning nil leaves the client's error exactly as it was.
//
// It must never make the client's response worse. The engine does not recover a panic on
// the fault path, so any panic here is recovered and the original error is kept.
func (p *Policy) OnFault(
	ctx context.Context,
	faultCtx *policy.FaultContext,
	params map[string]interface{},
) (resp *policy.FaultResponse) {
	if faultCtx == nil {
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			slog.ErrorContext(ctx, "openai-error-format: recovered from panic, keeping the original error",
				"policy", policyName, "route", faultCtx.RouteKey, "panic", fmt.Sprint(r))
			resp = nil
		}
	}()
	return openaierror.Format(faultCtx, openaierror.Options{MaxInspectBytes: p.maxInspectBytes})
}
