module github.com/wso2/gateway-controllers/policies/oauth2-generator

go 1.26.5

require (
	github.com/redis/go-redis/v9 v9.22.0
	github.com/wso2/api-platform/sdk/core v0.3.5
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	go.uber.org/atomic v1.11.0 // indirect
	golang.org/x/sys v0.30.0 // indirect
)

// TEMPORARY (session-local): points at the api-platform worktree carrying the
// unreleased UpstreamAttemptContext.ResolvedProvider field this file's
// OnUpstreamRequestBody depends on. Must be removed once sdk/core cuts a real
// release containing it.
replace github.com/wso2/api-platform/sdk/core => /Users/thenujan/Desktop/Git-Repos/api-platform/.claude/worktrees/llm-model-failover/sdk/core
