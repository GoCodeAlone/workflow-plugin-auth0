package internal

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Protect the release owner boundary in the ordinary test suite. This is a
// source regression; the actual producer archives still require qualification.
func TestReleaseWorkflowCustody(t *testing.T) {
	workflow, err := os.ReadFile("../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	goreleaser, err := os.ReadFile("../.goreleaser.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(workflow)
	// GitHub evaluates job-level env before a runner exists. The runner
	// context is allowed in step with/env, but must not leak into job env.
	jobEnv := strings.Index(text, "\n    env:\n")
	jobSteps := strings.Index(text, "\n    steps:\n")
	if jobEnv < 0 || jobSteps <= jobEnv ||
		regexp.MustCompile(`(?i)\$\{\{\s*runner(?:\.|\[)`).MatchString(text[jobEnv:jobSteps]) {
		t.Error("job environment must not depend on runner context")
	}
	if strings.Count(text, `WFCTL_BIN="$RUNNER_TEMP/auth0-wfctl-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT/wfctl"`) != 2 {
		t.Error("each verifier step must derive the exact installed path at runtime")
	}
	for _, required := range []string{
		"GoCodeAlone/setup-wfctl@4e13a33aa45854f7f457847b02c6ee86e1e51ea0",
		"version: v0.104.0",
		"a0cb54574ef42b6beed88f2b70fb9cb01bd29f8579b0bb6e44b49d626051b8a4",
		"use-cache: 'false'",
		"goreleaser/goreleaser-action@5daf1e915a5f0af01ddbcd89a43b8061ff4f1a89",
		"version: '2.20.7'",
		"persist-credentials: false",
		"if: github.event_name == 'push'",
		"types: [published]",
		"github.event_name == 'release'",
		"[[ -n \"$native\" ]]",
		"plugin verify-release-archives --plan",
		"plugin verify-capabilities --binary",
		"plugin validate-contract --for-publish --tag",
		".immutable==true",
		"\"plugin\": \"workflow-plugin-auth0\"",
		"Qualified draft observed; publication requires independent exact asset readback.",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("missing release custody requirement: %s", required)
		}
	}
	for _, forbidden := range []string{
		"skipping verify-capabilities",
		"gh release edit",
		"draft: false",
		"repos.updateRelease",
		"~> v2",
		"curl -sSfL -H",
		"tar -x",
	} {
		if strings.Contains(text, forbidden) {
			t.Errorf("unsafe release workflow path: %s", forbidden)
		}
	}
	if !strings.Contains(string(goreleaser), "draft: true") ||
		!strings.Contains(string(goreleaser), "go mod verify") ||
		strings.Contains(string(goreleaser), "go mod tidy") {
		t.Error("producer must stage a draft without mutating dependency locks")
	}
}
