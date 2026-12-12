package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/fencesandbox/fence/internal/sandbox"
	"github.com/fencesandbox/fence/internal/toolcall"
)

const fenceSandboxEnvVar = "FENCE_SANDBOX"

const untrustedFenceCommandReason = "nested Fence command does not use the active hook policy"

type hookFenceOptions struct {
	SettingsPath string
	TemplateName string
	// AllowWrap opts into rewriting allowed shell commands to fence -c.
	// Currently only meaningful for Codex hooks (intent-only by default).
	AllowWrap bool
}

type shellHookRequest struct {
	Command             string
	CWD                 string
	ToolInput           map[string]any
	SkipPureCDExemption bool
}

type shellHookResult struct {
	Decision     hookShellDecision
	Reason       string
	UpdatedInput map[string]any
}

type hookShellDecision int

const (
	hookShellNoChange hookShellDecision = iota
	hookShellDeny
	hookShellWrap
)

func (o hookFenceOptions) normalized() (hookFenceOptions, error) {
	if o.SettingsPath == "" {
		return o, nil
	}

	resolvedPath, err := resolveCLIPath(o.SettingsPath, "")
	if err != nil {
		return hookFenceOptions{}, err
	}

	o.SettingsPath = resolvedPath
	return o, nil
}

func (o hookFenceOptions) fenceArgs() []string {
	args := make([]string, 0, 4)
	if o.SettingsPath != "" {
		args = append(args, "--settings", o.SettingsPath)
	}
	if o.TemplateName != "" {
		args = append(args, "--template", o.TemplateName)
	}
	return args
}

func resolveFenceExecutable() string {
	fenceExePath, err := os.Executable()
	if err != nil || fenceExePath == "" {
		return "fence"
	}
	return filepath.Clean(fenceExePath)
}

func wrapShellCommand(command, fenceExePath string, extraFenceArgs []string) string {
	args := make([]string, 0, len(extraFenceArgs)+3)
	args = append(args, fenceExePath)
	args = append(args, extraFenceArgs...)
	args = append(args, "-c", command)
	return sandbox.ShellQuote(args)
}

func evaluateShellHookRequest(request shellHookRequest, fenceExePath string, extraFenceArgs []string) (shellHookResult, bool, error) {
	trimmed := strings.TrimSpace(request.Command)
	if trimmed == "" {
		return shellHookResult{}, false, nil
	}

	denyReason, blocked, err := checkHookCommandBlocked(request.Command, request.CWD, extraFenceArgs)
	if err != nil {
		return shellHookResult{}, false, err
	}
	if blocked {
		return shellHookResult{
			Decision: hookShellDeny,
			Reason:   denyReason,
		}, true, nil
	}

	if (!request.SkipPureCDExemption && isPureCDCommand(trimmed)) || isTrustedFencedCommand(trimmed, fenceExePath, extraFenceArgs) {
		return shellHookResult{}, false, nil
	}
	if isAlreadyFencedCommand(trimmed, request.CWD, fenceExePath) {
		return shellHookResult{
			Decision: hookShellDeny,
			Reason:   untrustedFenceCommandReason,
		}, true, nil
	}

	if os.Getenv(fenceSandboxEnvVar) == "1" {
		return shellHookResult{}, false, nil
	}

	updatedInput := cloneJSONMap(request.ToolInput)
	updatedInput["command"] = wrapShellCommand(request.Command, fenceExePath, extraFenceArgs)
	return shellHookResult{
		Decision:     hookShellWrap,
		UpdatedInput: updatedInput,
	}, true, nil
}

func buildCompatiblePreToolUseResponse(stdin io.Reader, fenceExePath string, extraFenceArgs []string) ([]byte, bool, error) {
	payload, err := io.ReadAll(stdin)
	if err != nil {
		return nil, false, fmt.Errorf("failed to read hook JSON: %w", err)
	}

	response, changed, err := buildClaudePreToolUseResponse(bytes.NewReader(payload), fenceExePath, extraFenceArgs)
	if err != nil {
		return nil, false, err
	}
	if changed {
		return response, true, nil
	}

	return buildCursorPreToolUseResponse(bytes.NewReader(payload), fenceExePath, extraFenceArgs)
}

func isHookCommandBlocked(command, commandCWD string, extraFenceArgs []string) (bool, error) {
	_, blocked, err := checkHookCommandBlocked(command, commandCWD, extraFenceArgs)
	return blocked, err
}

func checkHookCommandBlocked(command, commandCWD string, extraFenceArgs []string) (string, bool, error) {
	hookOptions, err := parseHookFenceOptionsArgs(extraFenceArgs)
	if err != nil {
		return "", false, err
	}

	activeConfig, err := loadActiveConfigAudit(commandCWD, hookOptions.SettingsPath, hookOptions.TemplateName)
	if err != nil {
		return "", false, err
	}

	if checkErr := sandbox.CheckCommand(command, activeConfig.Config); checkErr != nil {
		return checkErr.Error(), true, nil
	}
	return "", false, nil
}

func extractHookCommandCWD(toolInput map[string]any, fallback string) string {
	if cwd, ok := stringFromJSONMap(toolInput, "cwd"); ok {
		return cwd
	}
	if cwd, ok := stringFromJSONMap(toolInput, "working_directory"); ok {
		return cwd
	}
	if cwd, ok := stringFromJSONMap(toolInput, "workingDirectory"); ok {
		return cwd
	}
	return fallback
}

func stringFromJSONMap(input map[string]any, key string) (string, bool) {
	if input == nil {
		return "", false
	}
	value, ok := input[key]
	if !ok {
		return "", false
	}
	text, ok := value.(string)
	return text, ok && text != ""
}

func parseHookFenceOptionsArgs(args []string) (hookFenceOptions, error) {
	var hookOptions hookFenceOptions

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--settings" || arg == "-s":
			if i+1 >= len(args) {
				return hookFenceOptions{}, fmt.Errorf("missing value for %s", arg)
			}
			hookOptions.SettingsPath = args[i+1]
			i++
		case strings.HasPrefix(arg, "--settings="):
			hookOptions.SettingsPath = strings.TrimPrefix(arg, "--settings=")
		case arg == "--template" || arg == "-t":
			if i+1 >= len(args) {
				return hookFenceOptions{}, fmt.Errorf("missing value for %s", arg)
			}
			hookOptions.TemplateName = args[i+1]
			i++
		case strings.HasPrefix(arg, "--template="):
			hookOptions.TemplateName = strings.TrimPrefix(arg, "--template=")
		case arg == "--wrap":
			hookOptions.AllowWrap = true
		default:
			return hookFenceOptions{}, fmt.Errorf("unknown hook helper flag: %s", arg)
		}
	}

	if hookOptions.SettingsPath != "" && hookOptions.TemplateName != "" {
		return hookFenceOptions{}, fmt.Errorf("cannot use --settings and --template together")
	}

	return hookOptions.normalized()
}

func isPureCDCommand(command string) bool {
	return sandbox.IsPureCDCommand(command)
}

func isAlreadyFencedCommand(command, commandCWD, fenceExePath string) bool {
	cleanFenceExePath := ""
	resolvedFenceExePath := ""
	if fenceExePath != "" {
		cleanFenceExePath = filepath.Clean(fenceExePath)
		if resolved, err := filepath.EvalSymlinks(cleanFenceExePath); err == nil {
			resolvedFenceExePath = filepath.Clean(resolved)
		}
	}

	resolvedPathFence := ""
	if pathFence, err := exec.LookPath("fence"); err == nil {
		if resolved, err := filepath.EvalSymlinks(pathFence); err == nil {
			resolvedPathFence = filepath.Clean(resolved)
		} else {
			resolvedPathFence = filepath.Clean(pathFence)
		}
	}

	matched, truncated := sandbox.ContainsCommandInvocation(command, func(execToken string) bool {
		if execToken == "fence" || (fenceExePath != "" && execToken == fenceExePath) {
			return true
		}
		if !strings.ContainsRune(execToken, filepath.Separator) {
			return false
		}
		cleanExec := filepath.Clean(execToken)
		if !filepath.IsAbs(cleanExec) && commandCWD != "" {
			cleanExec = filepath.Clean(filepath.Join(commandCWD, cleanExec))
		}
		if cleanFenceExePath != "" && cleanExec == cleanFenceExePath {
			return true
		}
		resolvedExec := cleanExec
		if resolved, err := filepath.EvalSymlinks(cleanExec); err == nil {
			resolvedExec = filepath.Clean(resolved)
		}
		if resolvedFenceExePath != "" && resolvedExec == resolvedFenceExePath {
			return true
		}
		if resolvedPathFence != "" && resolvedExec == resolvedPathFence {
			return true
		}
		return false
	})
	return matched || truncated
}

func denyUntrustedFenceCommand(decision toolcall.Decision, commandCWD, fenceExePath string) toolcall.Decision {
	if decision.Outcome != toolcall.OutcomeAllow || decision.Domain != toolcall.DomainCommand {
		return decision
	}
	if !isAlreadyFencedCommand(strings.TrimSpace(decision.Value), commandCWD, fenceExePath) {
		return decision
	}

	decision.Outcome = toolcall.OutcomeDeny
	decision.Reason = untrustedFenceCommandReason
	return decision
}

func isTrustedFencedCommand(command, fenceExePath string, extraFenceArgs []string) bool {
	args, ok := parseCanonicalShellArgs(command)
	if !ok || len(args) != len(extraFenceArgs)+3 {
		return false
	}
	if args[0] != fenceExePath {
		return false
	}
	for i, arg := range extraFenceArgs {
		if args[i+1] != arg {
			return false
		}
	}
	return args[len(args)-2] == "-c"
}

// parseCanonicalShellArgs accepts only the literal shell syntax emitted by
// sandbox.ShellQuote. Re-quoting the parsed argv rejects alternate spellings,
// expansions, operators, and trailing shell commands.
func parseCanonicalShellArgs(command string) ([]string, bool) {
	var args []string
	var current strings.Builder
	var inSingleQuote bool
	var escaped bool
	var wordStarted bool

	for _, c := range command {
		switch {
		case escaped:
			current.WriteRune(c)
			escaped = false
			wordStarted = true
		case c == '\\' && !inSingleQuote:
			escaped = true
			wordStarted = true
		case c == '\'':
			inSingleQuote = !inSingleQuote
			wordStarted = true
		case c == ' ' && !inSingleQuote:
			if !wordStarted {
				return nil, false
			}
			args = append(args, current.String())
			current.Reset()
			wordStarted = false
		default:
			current.WriteRune(c)
			wordStarted = true
		}
	}

	if escaped || inSingleQuote || !wordStarted {
		return nil, false
	}
	args = append(args, current.String())
	return args, sandbox.ShellQuote(args) == command
}

func cloneJSONMap(input map[string]any) map[string]any {
	cloned := make(map[string]any, len(input))
	for key, value := range input {
		cloned[key] = value
	}
	return cloned
}
