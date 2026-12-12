package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fencesandbox/fence/internal/sandbox"
)

func isolateClaudeHookTestHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
}

func TestBuildClaudePreToolUseResponse_WrapsBashCommand(t *testing.T) {
	isolateClaudeHookTestHome(t)
	t.Setenv(fenceSandboxEnvVar, "")

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {
			"command": "npm test",
			"description": "Run tests",
			"timeout": 120000,
			"run_in_background": true
		}
	}`

	response, changed, err := buildClaudePreToolUseResponse(strings.NewReader(input), "/usr/local/bin/fence", nil)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if !changed {
		t.Fatal("expected Bash command to be rewritten")
	}

	var decoded claudePreToolUseResponse
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	if decoded.HookSpecificOutput == nil {
		t.Fatal("expected hookSpecificOutput in response")
	}
	if decoded.HookSpecificOutput.PermissionDecision != "allow" {
		t.Fatalf("expected permissionDecision allow, got %q", decoded.HookSpecificOutput.PermissionDecision)
	}

	wantCommand := sandbox.ShellQuote([]string{"/usr/local/bin/fence", "-c", "npm test"})
	if got := decoded.HookSpecificOutput.UpdatedInput["command"]; got != wantCommand {
		t.Fatalf("expected wrapped command %q, got %#v", wantCommand, got)
	}
	if got := decoded.HookSpecificOutput.UpdatedInput["description"]; got != "Run tests" {
		t.Fatalf("expected description to be preserved, got %#v", got)
	}
	if got := decoded.HookSpecificOutput.UpdatedInput["run_in_background"]; got != true {
		t.Fatalf("expected run_in_background to be preserved, got %#v", got)
	}
	if got := decoded.HookSpecificOutput.UpdatedInput["timeout"]; got != float64(120000) {
		t.Fatalf("expected timeout to be preserved, got %#v", got)
	}
}

func TestBuildClaudePreToolUseResponse_SkipsPureCD(t *testing.T) {
	isolateClaudeHookTestHome(t)
	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {
			"command": "cd ../repo"
		}
	}`

	_, changed, err := buildClaudePreToolUseResponse(strings.NewReader(input), "/usr/local/bin/fence", nil)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if changed {
		t.Fatal("expected pure cd command to be skipped")
	}
}

func TestBuildClaudePreToolUseResponse_SkipsAlreadyFencedCommand(t *testing.T) {
	isolateClaudeHookTestHome(t)
	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {
			"command": "/usr/local/bin/fence -c 'npm test'"
		}
	}`

	_, changed, err := buildClaudePreToolUseResponse(strings.NewReader(input), "/usr/local/bin/fence", nil)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if changed {
		t.Fatal("expected already-fenced command to be skipped")
	}
}

func TestBuildClaudePreToolUseResponse_DeniesFenceWithDifferentPolicy(t *testing.T) {
	t.Setenv(fenceSandboxEnvVar, "")

	settingsPath := filepath.Join(t.TempDir(), "strict.json")
	if err := os.WriteFile(settingsPath, []byte(`{
  "command": {
    "useDefaults": false
  }
}`), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {
			"command": "fence --settings /tmp/weaker.json -c 'npm test'"
		}
	}`

	response, changed, err := buildClaudePreToolUseResponse(
		strings.NewReader(input),
		"/usr/local/bin/fence",
		[]string{"--settings", settingsPath},
	)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if !changed {
		t.Fatal("expected alternate-policy Fence command to be denied")
	}

	var decoded claudePreToolUseResponse
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if decoded.HookSpecificOutput == nil {
		t.Fatal("expected hookSpecificOutput in response")
	}
	if got := decoded.HookSpecificOutput.PermissionDecision; got != "deny" {
		t.Fatalf("expected permissionDecision deny, got %q", got)
	}
}

func TestBuildClaudePreToolUseResponse_IgnoresNonBashEvent(t *testing.T) {
	input := `{
		"hook_event_name": "PostToolUse",
		"tool_name": "Read",
		"tool_input": {
			"file_path": "/tmp/test.txt"
		}
	}`

	_, changed, err := buildClaudePreToolUseResponse(strings.NewReader(input), "/usr/local/bin/fence", nil)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if changed {
		t.Fatal("expected non-Bash event to be ignored")
	}
}

func TestBuildClaudePreToolUseResponse_InvalidJSON(t *testing.T) {
	_, _, err := buildClaudePreToolUseResponse(strings.NewReader(`{`), "/usr/local/bin/fence", nil)
	if err == nil {
		t.Fatal("expected invalid JSON to return an error")
	}
}

func TestBuildClaudePreToolUseResponse_LeavesCommandUnchangedInsideFence(t *testing.T) {
	isolateClaudeHookTestHome(t)
	t.Setenv(fenceSandboxEnvVar, "1")

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {
			"command": "npm test"
		}
	}`

	_, changed, err := buildClaudePreToolUseResponse(strings.NewReader(input), "/usr/local/bin/fence", nil)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if changed {
		t.Fatal("expected command to stay unchanged when already inside Fence")
	}
}

func TestBuildClaudePreToolUseResponse_UsesPinnedSettings(t *testing.T) {
	t.Setenv(fenceSandboxEnvVar, "")
	settingsPath := filepath.Join(t.TempDir(), "fence policy.json")
	if err := os.WriteFile(settingsPath, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {
			"command": "npm test"
		}
	}`

	response, changed, err := buildClaudePreToolUseResponse(
		strings.NewReader(input),
		"/usr/local/bin/fence",
		[]string{"--settings", settingsPath},
	)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if !changed {
		t.Fatal("expected Bash command to be rewritten")
	}

	var decoded claudePreToolUseResponse
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	wantCommand := sandbox.ShellQuote([]string{"/usr/local/bin/fence", "--settings", settingsPath, "-c", "npm test"})
	if got := decoded.HookSpecificOutput.UpdatedInput["command"]; got != wantCommand {
		t.Fatalf("expected wrapped command %q, got %#v", wantCommand, got)
	}
}

func TestBuildClaudePreToolUseResponse_DeniesBlockedCommandInsideFence(t *testing.T) {
	t.Setenv(fenceSandboxEnvVar, "1")

	settingsPath := filepath.Join(t.TempDir(), "fence.json")
	content := `{
  "command": {
    "deny": ["npm test"],
    "useDefaults": false
  }
}`
	if err := os.WriteFile(settingsPath, []byte(content), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {
			"command": "npm test"
		}
	}`

	response, changed, err := buildClaudePreToolUseResponse(
		strings.NewReader(input),
		"/usr/local/bin/fence",
		[]string{"--settings", settingsPath},
	)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if !changed {
		t.Fatal("expected blocked command to produce a deny response")
	}

	var decoded claudePreToolUseResponse
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	if decoded.HookSpecificOutput == nil {
		t.Fatal("expected hookSpecificOutput in response")
	}
	if got := decoded.HookSpecificOutput.PermissionDecision; got != "deny" {
		t.Fatalf("expected permissionDecision deny, got %q", got)
	}
	if decoded.HookSpecificOutput.UpdatedInput != nil {
		t.Fatalf("expected deny response to omit updatedInput, got %#v", decoded.HookSpecificOutput.UpdatedInput)
	}
}

func TestBuildClaudePreToolUseResponse_UsesPayloadCWDForOuterDeny(t *testing.T) {
	repoDir := t.TempDir()
	settingsPath := filepath.Join(repoDir, "fence.json")
	content := `{
  "command": {
    "deny": ["ls"],
    "useDefaults": false
  }
}`
	if err := os.WriteFile(settingsPath, []byte(content), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Bash",
		"tool_input": {
			"command": "pwd && ls",
			"cwd": "` + repoDir + `"
		},
		"cwd": "` + repoDir + `"
	}`

	response, changed, err := buildClaudePreToolUseResponse(strings.NewReader(input), "/usr/local/bin/fence", nil)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if !changed {
		t.Fatal("expected blocked command to produce a deny response")
	}

	var decoded claudePreToolUseResponse
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	if decoded.HookSpecificOutput == nil {
		t.Fatal("expected hookSpecificOutput in response")
	}
	if got := decoded.HookSpecificOutput.PermissionDecision; got != "deny" {
		t.Fatalf("expected permissionDecision deny, got %q", got)
	}
	if decoded.HookSpecificOutput.UpdatedInput != nil {
		t.Fatalf("expected deny response to omit updatedInput, got %#v", decoded.HookSpecificOutput.UpdatedInput)
	}
}

func TestRunClaudePreToolUse_AcceptsCursorPayload(t *testing.T) {
	isolateClaudeHookTestHome(t)
	t.Setenv(fenceSandboxEnvVar, "")

	input := `{
		"hook_event_name": "preToolUse",
		"tool_name": "Shell",
		"tool_input": {
			"command": "npm test",
			"timeout": 30000
		}
	}`

	var stdout bytes.Buffer
	if err := runClaudePreToolUse(strings.NewReader(input), &stdout, "/usr/local/bin/fence", nil); err != nil {
		t.Fatalf("runClaudePreToolUse() error = %v", err)
	}

	var decoded cursorPreToolUseResponse
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}

	if got := decoded.Permission; got != "allow" {
		t.Fatalf("expected permission allow, got %q", got)
	}
	if !decoded.Continue {
		t.Fatal("expected continue=true in response")
	}
	wantCommand := sandbox.ShellQuote([]string{"/usr/local/bin/fence", "-c", "npm test"})
	if got := decoded.UpdatedInput["command"]; got != wantCommand {
		t.Fatalf("expected wrapped command %q, got %#v", wantCommand, got)
	}
}

func TestBuildClaudePreToolUseResponse_WrapsMonitorCommand(t *testing.T) {
	isolateClaudeHookTestHome(t)
	t.Setenv(fenceSandboxEnvVar, "")

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Monitor",
		"tool_input": {
			"command": "git clean -f",
			"description": "remove untracked files",
			"timeout_ms": 300000,
			"persistent": true
		},
		"cwd": "` + t.TempDir() + `"
	}`

	response, changed, err := buildClaudePreToolUseResponse(strings.NewReader(input), "/usr/local/bin/fence", nil)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if !changed {
		t.Fatal("expected Monitor command to be rewritten")
	}

	var decoded claudePreToolUseResponse
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if decoded.HookSpecificOutput == nil {
		t.Fatal("expected hookSpecificOutput in response")
	}
	if got := decoded.HookSpecificOutput.PermissionDecision; got != "allow" {
		t.Fatalf("expected permissionDecision allow, got %q", got)
	}

	wantCommand := sandbox.ShellQuote([]string{"/usr/local/bin/fence", "-c", "git clean -f"})
	if got := decoded.HookSpecificOutput.UpdatedInput["command"]; got != wantCommand {
		t.Fatalf("expected wrapped command %q, got %#v", wantCommand, got)
	}
	if got := decoded.HookSpecificOutput.UpdatedInput["description"]; got != "remove untracked files" {
		t.Fatalf("expected description to be preserved, got %#v", got)
	}
	if got := decoded.HookSpecificOutput.UpdatedInput["timeout_ms"]; got != float64(300000) {
		t.Fatalf("expected timeout_ms to be preserved, got %#v", got)
	}
	if got := decoded.HookSpecificOutput.UpdatedInput["persistent"]; got != true {
		t.Fatalf("expected persistent to be preserved, got %#v", got)
	}
}

func TestBuildClaudePreToolUseResponse_WrapsMonitorPureCD(t *testing.T) {
	isolateClaudeHookTestHome(t)
	t.Setenv(fenceSandboxEnvVar, "")

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Monitor",
		"tool_input": {
			"command": "cd ../repo",
			"description": "change directory"
		}
	}`

	response, changed, err := buildClaudePreToolUseResponse(strings.NewReader(input), "/usr/local/bin/fence", nil)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if !changed {
		t.Fatal("expected Monitor pure cd command to be rewritten")
	}

	var decoded claudePreToolUseResponse
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	wantCommand := sandbox.ShellQuote([]string{"/usr/local/bin/fence", "-c", "cd ../repo"})
	if got := decoded.HookSpecificOutput.UpdatedInput["command"]; got != wantCommand {
		t.Fatalf("expected wrapped command %q, got %#v", wantCommand, got)
	}
}

func TestBuildClaudePreToolUseResponse_DeniesBlockedMonitorCommand(t *testing.T) {
	t.Setenv(fenceSandboxEnvVar, "")

	settingsPath := filepath.Join(t.TempDir(), "fence.json")
	content := `{
  "command": {
    "deny": ["git push"],
    "useDefaults": false
  }
}`
	if err := os.WriteFile(settingsPath, []byte(content), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Monitor",
		"tool_input": {
			"command": "git push origin main",
			"description": "push branch"
		}
	}`

	response, changed, err := buildClaudePreToolUseResponse(
		strings.NewReader(input),
		"/usr/local/bin/fence",
		[]string{"--settings", settingsPath},
	)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if !changed {
		t.Fatal("expected blocked Monitor command to produce a deny response")
	}

	var decoded claudePreToolUseResponse
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if decoded.HookSpecificOutput == nil {
		t.Fatal("expected hookSpecificOutput in response")
	}
	if got := decoded.HookSpecificOutput.PermissionDecision; got != "deny" {
		t.Fatalf("expected permissionDecision deny, got %q", got)
	}
	if decoded.HookSpecificOutput.PermissionDecisionReason == "" {
		t.Fatal("expected non-empty permissionDecisionReason on deny")
	}
	if decoded.HookSpecificOutput.UpdatedInput != nil {
		t.Fatalf("expected deny response to omit updatedInput, got %#v", decoded.HookSpecificOutput.UpdatedInput)
	}
}

func TestBuildClaudePreToolUseResponse_DeniesMonitorAlternatePolicyFence(t *testing.T) {
	t.Setenv(fenceSandboxEnvVar, "")

	settingsPath := filepath.Join(t.TempDir(), "strict.json")
	if err := os.WriteFile(settingsPath, []byte(`{"command":{"useDefaults":false}}`), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Monitor",
		"tool_input": {
			"command": "fence --settings /tmp/weaker.json -c 'npm test'"
		}
	}`

	response, changed, err := buildClaudePreToolUseResponse(
		strings.NewReader(input),
		"/usr/local/bin/fence",
		[]string{"--settings", settingsPath},
	)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if !changed {
		t.Fatal("expected alternate-policy Fence Monitor command to be denied")
	}

	var decoded claudePreToolUseResponse
	if err := json.Unmarshal(response, &decoded); err != nil {
		t.Fatalf("json.Unmarshal() error = %v", err)
	}
	if got := decoded.HookSpecificOutput.PermissionDecision; got != "deny" {
		t.Fatalf("expected permissionDecision deny, got %q", got)
	}
	if got := decoded.HookSpecificOutput.PermissionDecisionReason; got != untrustedFenceCommandReason {
		t.Fatalf("expected reason %q, got %q", untrustedFenceCommandReason, got)
	}
}

func TestBuildClaudePreToolUseResponse_LeavesMonitorCommandUnchangedInsideFence(t *testing.T) {
	isolateClaudeHookTestHome(t)
	t.Setenv(fenceSandboxEnvVar, "1")

	input := `{
		"hook_event_name": "PreToolUse",
		"tool_name": "Monitor",
		"tool_input": {
			"command": "tail -f /tmp/app.log",
			"description": "watch logs"
		}
	}`

	_, changed, err := buildClaudePreToolUseResponse(strings.NewReader(input), "/usr/local/bin/fence", nil)
	if err != nil {
		t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
	}
	if changed {
		t.Fatal("expected Monitor command to stay unchanged when already inside Fence")
	}
}

func TestBuildClaudePreToolUseResponse_MonitorWebSocketPolicy(t *testing.T) {
	t.Setenv(fenceSandboxEnvVar, "")

	settingsPath := filepath.Join(t.TempDir(), "network.json")
	content := `{
  "network": {
    "allowedDomains": ["*.example.com"],
    "deniedDomains": ["blocked.example.com"]
  }
}`
	if err := os.WriteFile(settingsPath, []byte(content), 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	t.Run("denies disallowed domain", func(t *testing.T) {
		input := `{
			"hook_event_name": "PreToolUse",
			"tool_name": "Monitor",
			"tool_input": {
				"ws": {"url": "wss://other.invalid/events"},
				"description": "watch ws"
			}
		}`

		response, changed, err := buildClaudePreToolUseResponse(
			strings.NewReader(input),
			"/usr/local/bin/fence",
			[]string{"--settings", settingsPath},
		)
		if err != nil {
			t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
		}
		if !changed {
			t.Fatal("expected disallowed Monitor WebSocket to be denied")
		}

		var decoded claudePreToolUseResponse
		if err := json.Unmarshal(response, &decoded); err != nil {
			t.Fatalf("json.Unmarshal() error = %v", err)
		}
		if got := decoded.HookSpecificOutput.PermissionDecision; got != "deny" {
			t.Fatalf("expected permissionDecision deny, got %q", got)
		}
		if decoded.HookSpecificOutput.PermissionDecisionReason == "" {
			t.Fatal("expected non-empty permissionDecisionReason")
		}
	})

	t.Run("denies explicitly denied domain", func(t *testing.T) {
		input := `{
			"hook_event_name": "PreToolUse",
			"tool_name": "Monitor",
			"tool_input": {
				"ws": {"url": "wss://blocked.example.com/events"}
			}
		}`

		response, changed, err := buildClaudePreToolUseResponse(
			strings.NewReader(input),
			"/usr/local/bin/fence",
			[]string{"--settings", settingsPath},
		)
		if err != nil {
			t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
		}
		if !changed {
			t.Fatal("expected explicitly denied Monitor WebSocket to be denied")
		}

		var decoded claudePreToolUseResponse
		if err := json.Unmarshal(response, &decoded); err != nil {
			t.Fatalf("json.Unmarshal() error = %v", err)
		}
		if got := decoded.HookSpecificOutput.PermissionDecision; got != "deny" {
			t.Fatalf("expected permissionDecision deny, got %q", got)
		}
	})

	t.Run("passes through allowed domain without auto-allow", func(t *testing.T) {
		input := `{
			"hook_event_name": "PreToolUse",
			"tool_name": "Monitor",
			"tool_input": {
				"ws": {"url": "wss://stream.example.com/events", "protocols": ["v1"]},
				"description": "watch allowed ws"
			}
		}`

		_, changed, err := buildClaudePreToolUseResponse(
			strings.NewReader(input),
			"/usr/local/bin/fence",
			[]string{"--settings", settingsPath},
		)
		if err != nil {
			t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
		}
		if changed {
			t.Fatal("expected allowed Monitor WebSocket to pass through without auto-approving")
		}
	})

	t.Run("skips preflight when already inside Fence", func(t *testing.T) {
		t.Setenv(fenceSandboxEnvVar, "1")
		input := `{
			"hook_event_name": "PreToolUse",
			"tool_name": "Monitor",
			"tool_input": {
				"ws": {"url": "ws://localhost:3000/events"}
			}
		}`

		_, changed, err := buildClaudePreToolUseResponse(
			strings.NewReader(input),
			"/usr/local/bin/fence",
			[]string{"--settings", settingsPath},
		)
		if err != nil {
			t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
		}
		if changed {
			t.Fatal("expected Monitor WebSocket inside Fence to defer to outer sandbox")
		}
	})
}

func TestBuildClaudePreToolUseResponse_DeniesMalformedMonitorInput(t *testing.T) {
	t.Setenv(fenceSandboxEnvVar, "")

	testCases := []struct {
		name      string
		toolInput string
	}{
		{
			name:      "missing command and ws",
			toolInput: `{"description": "nothing"}`,
		},
		{
			name:      "both command and ws",
			toolInput: `{"command": "echo hi", "ws": {"url": "wss://example.com"}}`,
		},
		{
			name:      "non-string command",
			toolInput: `{"command": 123}`,
		},
		{
			name:      "empty command",
			toolInput: `{"command": "   "}`,
		},
		{
			name:      "non-object ws",
			toolInput: `{"ws": "wss://example.com"}`,
		},
		{
			name:      "missing ws url",
			toolInput: `{"ws": {"protocols": ["v1"]}}`,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			input := `{"hook_event_name": "PreToolUse", "tool_name": "Monitor", "tool_input": ` + tc.toolInput + `}`
			response, changed, err := buildClaudePreToolUseResponse(strings.NewReader(input), "/usr/local/bin/fence", nil)
			if err != nil {
				t.Fatalf("buildClaudePreToolUseResponse() error = %v", err)
			}
			if !changed {
				t.Fatalf("expected malformed Monitor input %s to be denied", tc.name)
			}

			var decoded claudePreToolUseResponse
			if err := json.Unmarshal(response, &decoded); err != nil {
				t.Fatalf("json.Unmarshal() error = %v", err)
			}
			if decoded.HookSpecificOutput == nil || decoded.HookSpecificOutput.PermissionDecision != "deny" {
				t.Fatalf("expected deny response, got %#v", decoded.HookSpecificOutput)
			}
			if decoded.HookSpecificOutput.PermissionDecisionReason == "" {
				t.Fatal("expected non-empty permissionDecisionReason")
			}
		})
	}
}
