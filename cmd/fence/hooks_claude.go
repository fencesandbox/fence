package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/fencesandbox/fence/internal/proxy"
)

const claudePreToolUseMode = "--claude-pre-tool-use"

type claudePreToolUseEvent struct {
	HookEventName string         `json:"hook_event_name"`
	ToolName      string         `json:"tool_name"`
	ToolInput     map[string]any `json:"tool_input"`
	CWD           string         `json:"cwd,omitempty"`
}

type claudePreToolUseResponse struct {
	HookSpecificOutput *claudePreToolUseHookSpecificOutput `json:"hookSpecificOutput,omitempty"`
}

type claudePreToolUseHookSpecificOutput struct {
	HookEventName            string         `json:"hookEventName"`
	PermissionDecision       string         `json:"permissionDecision"`
	PermissionDecisionReason string         `json:"permissionDecisionReason,omitempty"`
	UpdatedInput             map[string]any `json:"updatedInput,omitempty"`
}

func runClaudePreToolUseMode() error {
	return runClaudePreToolUse(os.Stdin, os.Stdout, resolveFenceExecutable(), os.Args[2:])
}

func runClaudePreToolUse(stdin io.Reader, stdout io.Writer, fenceExePath string, extraFenceArgs []string) error {
	response, changed, err := buildCompatiblePreToolUseResponse(stdin, fenceExePath, extraFenceArgs)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}

	_, err = fmt.Fprintln(stdout, string(response))
	return err
}

func buildClaudePreToolUseResponse(stdin io.Reader, fenceExePath string, extraFenceArgs []string) ([]byte, bool, error) {
	var event claudePreToolUseEvent
	decoder := json.NewDecoder(stdin)
	decoder.UseNumber()
	if err := decoder.Decode(&event); err != nil {
		return nil, false, fmt.Errorf("failed to decode Claude hook JSON: %w", err)
	}

	if event.HookEventName != "PreToolUse" {
		return nil, false, nil
	}

	switch event.ToolName {
	case "Bash":
		command, ok := event.ToolInput["command"].(string)
		if !ok {
			return nil, false, fmt.Errorf("bash tool_input.command missing or not a string")
		}
		return evaluateClaudeShellResponse(event, command, false, fenceExePath, extraFenceArgs)
	case "Monitor":
		return buildClaudeMonitorPreToolUseResponse(event, fenceExePath, extraFenceArgs)
	default:
		return nil, false, nil
	}
}

func buildClaudeMonitorPreToolUseResponse(event claudePreToolUseEvent, fenceExePath string, extraFenceArgs []string) ([]byte, bool, error) {
	rawCommand, hasCommand := event.ToolInput["command"]
	if hasCommand && rawCommand == nil {
		hasCommand = false
	}
	rawWS, hasWS := event.ToolInput["ws"]
	if hasWS && rawWS == nil {
		hasWS = false
	}

	switch {
	case hasCommand && hasWS:
		return marshalClaudeDenyResponse("Monitor tool_input cannot specify both command and ws")
	case hasCommand:
		command, ok := rawCommand.(string)
		if !ok {
			return marshalClaudeDenyResponse("Monitor tool_input.command must be a string")
		}
		if strings.TrimSpace(command) == "" {
			return marshalClaudeDenyResponse("Monitor tool_input.command must not be empty")
		}
		return evaluateClaudeShellResponse(event, command, true, fenceExePath, extraFenceArgs)
	case hasWS:
		wsConfig, ok := rawWS.(map[string]any)
		if !ok {
			return marshalClaudeDenyResponse("Monitor tool_input.ws must be an object")
		}
		wsURL, ok := wsConfig["url"].(string)
		if !ok || strings.TrimSpace(wsURL) == "" {
			return marshalClaudeDenyResponse("Monitor tool_input.ws.url missing or not a string")
		}
		if os.Getenv(fenceSandboxEnvVar) == "1" {
			return nil, false, nil
		}
		hookOptions, err := parseHookFenceOptionsArgs(extraFenceArgs)
		if err != nil {
			return nil, false, err
		}
		cwd := extractHookCommandCWD(event.ToolInput, event.CWD)
		activeConfig, err := loadActiveConfigAudit(cwd, hookOptions.SettingsPath, hookOptions.TemplateName)
		if err != nil {
			return nil, false, err
		}
		if checkErr := proxy.CheckURL(wsURL, activeConfig.Config); checkErr != nil {
			return marshalClaudeDenyResponse(fmt.Sprintf("Monitor WebSocket blocked by Fence policy: %v", checkErr))
		}
		return nil, false, nil
	default:
		return marshalClaudeDenyResponse("Monitor tool_input missing supported target (expected command or ws)")
	}
}

func evaluateClaudeShellResponse(event claudePreToolUseEvent, command string, skipPureCDExemption bool, fenceExePath string, extraFenceArgs []string) ([]byte, bool, error) {
	result, changed, err := evaluateShellHookRequest(shellHookRequest{
		Command:             command,
		CWD:                 extractHookCommandCWD(event.ToolInput, event.CWD),
		ToolInput:           event.ToolInput,
		SkipPureCDExemption: skipPureCDExemption,
	}, fenceExePath, extraFenceArgs)
	if err != nil {
		return nil, false, err
	}
	if !changed {
		return nil, false, nil
	}

	switch result.Decision {
	case hookShellDeny:
		return marshalClaudeDenyResponse(result.Reason)
	case hookShellWrap:
		return marshalClaudePreToolUseResponse(claudePreToolUseHookSpecificOutput{
			HookEventName:      "PreToolUse",
			PermissionDecision: "allow",
			UpdatedInput:       result.UpdatedInput,
		})
	default:
		return nil, false, nil
	}
}

func marshalClaudeDenyResponse(reason string) ([]byte, bool, error) {
	return marshalClaudePreToolUseResponse(claudePreToolUseHookSpecificOutput{
		HookEventName:            "PreToolUse",
		PermissionDecision:       "deny",
		PermissionDecisionReason: reason,
	})
}

func marshalClaudePreToolUseResponse(output claudePreToolUseHookSpecificOutput) ([]byte, bool, error) {
	response := claudePreToolUseResponse{
		HookSpecificOutput: &output,
	}
	data, err := json.Marshal(response)
	if err != nil {
		return nil, false, fmt.Errorf("failed to encode Claude hook response: %w", err)
	}
	return data, true, nil
}
