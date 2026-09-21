module github.com/wso2/gateway-controllers/policies/openai-to-anthropic-transformer

go 1.26.2

require github.com/wso2/api-platform/sdk/core v0.2.14

// TEMPORARY (session-local): points at the api-platform worktree carrying the
// unreleased UpstreamAttemptContext.ResolvedModel/ResolvedProvider/ResponseStatusCode
// fields this file's OnUpstreamRequestBody/OnUpstreamResponseBody depend on.
// Must be removed once sdk/core cuts a real release containing them.
replace github.com/wso2/api-platform/sdk/core => /Users/thenujan/Desktop/Git-Repos/api-platform/.claude/worktrees/llm-model-failover/sdk/core
