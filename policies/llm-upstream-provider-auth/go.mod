module github.com/wso2/gateway-controllers/policies/llm-upstream-provider-auth

go 1.26.5

require github.com/wso2/api-platform/sdk/core v0.3.5

// TEMPORARY (session-local): points at the api-platform worktree carrying the
// unreleased UpstreamAttemptContext.ResolvedProvider field this policy's
// OnUpstreamRequestBody depends on. Must be removed once sdk/core cuts a real
// release containing it.
replace github.com/wso2/api-platform/sdk/core => /Users/thenujan/Desktop/Git-Repos/api-platform/.claude/worktrees/llm-model-failover/sdk/core
