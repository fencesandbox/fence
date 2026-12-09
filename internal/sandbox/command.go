package sandbox

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/fencesandbox/fence/internal/config"
)

// CommandBlockedError is returned when a command is blocked by policy.
type CommandBlockedError struct {
	Command       string
	BlockedPrefix string
	IsDefault     bool
}

func (e *CommandBlockedError) Error() string {
	if e.IsDefault {
		return fmt.Sprintf("command blocked by default sandbox command policy: %q matches %q", e.Command, e.BlockedPrefix)
	}
	return fmt.Sprintf("command blocked by sandbox command policy: %q matches %q", e.Command, e.BlockedPrefix)
}

// CheckCommand checks if a command is allowed by the configuration.
// It parses shell command strings using a shell AST parser, recursively unwraps
// common command launchers/nested shells, and checks each command against policy.
// Returns nil if allowed, or CommandBlockedError/SSHBlockedError if blocked.
func CheckCommand(command string, cfg *config.Config) error {
	if cfg == nil {
		cfg = config.Default()
	}

	parsed := extractShellCommands(command)
	for _, subCmd := range parsed.Commands {
		if err := checkSingleCommandTokens(subCmd.Tokens, subCmd.Raw, cfg); err != nil {
			return err
		}
	}

	if parsed.DepthExceeded && hasActiveCommandPolicy(cfg) {
		return &CommandBlockedError{
			Command:       command,
			BlockedPrefix: "max command expansion depth exceeded",
		}
	}

	return nil
}

func hasActiveCommandPolicy(cfg *config.Config) bool {
	if cfg == nil {
		return true
	}
	return len(cfg.Command.Deny) > 0 ||
		cfg.Command.UseDefaultDeniedCommands() ||
		len(cfg.SSH.AllowedHosts) > 0 ||
		len(cfg.SSH.DeniedHosts) > 0
}

// checkSingleCommandTokens checks a single tokenized command against the policy.
func checkSingleCommandTokens(tokens []string, raw string, cfg *config.Config) error {
	actualTokens := normalizeTokenSlice(tokens)
	if len(actualTokens) == 0 {
		return nil
	}

	// Check if explicitly allowed (takes precedence over deny)
	for _, allow := range cfg.Command.Allow {
		if matchesTokenizedCommandRule(actualTokens, normalizeCommandTokens(allow)) {
			return nil
		}
	}

	// Check user-defined deny list
	for _, deny := range cfg.Command.Deny {
		if matchesTokenizedCommandRule(actualTokens, normalizeCommandTokens(deny)) {
			return &CommandBlockedError{
				Command:       raw,
				BlockedPrefix: deny,
				IsDefault:     false,
			}
		}
	}

	// Check default deny list (if enabled)
	if cfg.Command.UseDefaultDeniedCommands() {
		for _, deny := range config.DefaultDeniedCommands {
			if matchesTokenizedCommandRule(actualTokens, normalizeCommandTokens(deny)) {
				return &CommandBlockedError{
					Command:       raw,
					BlockedPrefix: deny,
					IsDefault:     true,
				}
			}
		}
	}

	// Check SSH-specific policies if this is an SSH command
	if err := checkSSHCommandTokens(tokens, cfg); err != nil {
		return err
	}

	return nil
}

// parseShellCommand extracts individual command strings from a shell command.
// Handles pipelines, chains, subshells, command/process substitutions,
// control-flow blocks, nested shell invocations, and common command wrappers.
func parseShellCommand(command string) []string {
	parsed := extractShellCommands(command)
	if len(parsed.Commands) == 0 {
		return nil
	}
	commands := make([]string, 0, len(parsed.Commands))
	for _, cmd := range parsed.Commands {
		commands = append(commands, cmd.Raw)
	}
	return commands
}

// tokenizeCommand splits a command string into tokens, respecting quotes.
func tokenizeCommand(command string) []string {
	var tokens []string
	var current strings.Builder
	var inSingleQuote, inDoubleQuote bool

	for _, c := range command {
		switch {
		case c == '\'' && !inDoubleQuote:
			inSingleQuote = !inSingleQuote
		case c == '"' && !inSingleQuote:
			inDoubleQuote = !inDoubleQuote
		case (c == ' ' || c == '\t') && !inSingleQuote && !inDoubleQuote:
			if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(c)
		}
	}

	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}

	return tokens
}

// normalizeCommand normalizes a command for matching.
// - Strips leading path from the command (e.g., /usr/bin/git -> git)
// - Collapses multiple spaces
func normalizeCommand(command string) string {
	tokens := normalizeCommandTokens(command)
	if len(tokens) == 0 {
		return ""
	}

	return strings.Join(tokens, " ")
}

func normalizeCommandTokens(command string) []string {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil
	}

	return normalizeTokenSlice(tokenizeCommand(command))
}

func normalizeTokenSlice(tokens []string) []string {
	if len(tokens) == 0 {
		return nil
	}

	normalized := append([]string(nil), tokens...)
	normalized[0] = filepath.Base(normalized[0])
	return normalized
}

// matchesPrefix checks if a command matches a blocked prefix.
// The prefix matches if the command starts with the prefix followed by
// end of string, a space, or other argument.
func matchesPrefix(command, prefix string) bool {
	return matchesTokenizedCommandRule(normalizeCommandTokens(command), normalizeCommandTokens(prefix))
}

// matchesTokenizedCommandRule applies Fence's command-prefix semantics to
// normalized token slices.
//
// Semantics:
//   - The executable token is always matched positionally.
//   - Tokens ending in "=" act as presence checks that may appear later in the
//     remaining argv.
//   - Before the first subcommand-like rule token, leading actual argv flags are
//     skipped so rules like "docker run --privileged" still match
//     "docker --debug run --privileged".
//   - Other tokens remain positional.
func matchesTokenizedCommandRule(actualTokens, ruleTokens []string) bool {
	if len(actualTokens) == 0 || len(ruleTokens) == 0 || len(actualTokens) < len(ruleTokens) {
		return false
	}
	if actualTokens[0] != ruleTokens[0] {
		return false
	}

	positionalIndex := 1
	allowLeadingGlobalFlags := true
	for _, want := range ruleTokens[1:] {
		if strings.HasSuffix(want, "=") {
			matched := false
			for _, got := range actualTokens[positionalIndex:] {
				if strings.HasPrefix(got, want) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
			continue
		}

		if allowLeadingGlobalFlags && isSubcommandLikeRuleToken(want) {
			positionalIndex = skipLeadingGlobalFlagTokens(actualTokens, positionalIndex, want)
			allowLeadingGlobalFlags = false
		}

		if positionalIndex >= len(actualTokens) || actualTokens[positionalIndex] != want {
			return false
		}
		positionalIndex++
	}

	return true
}

func isSubcommandLikeRuleToken(token string) bool {
	return token != "" && token != "--" && !strings.HasPrefix(token, "-") && !strings.HasSuffix(token, "=")
}

func skipLeadingGlobalFlagTokens(actualTokens []string, positionalIndex int, firstSubcommandToken string) int {
	for positionalIndex < len(actualTokens) {
		token := actualTokens[positionalIndex]
		if token == "--" || !strings.HasPrefix(token, "-") {
			return positionalIndex
		}

		positionalIndex++

		// Some leading global flags accept a separate value. If the next token is
		// a non-flag and is not the subcommand we're trying to match, treat it as
		// an option value and continue scanning for the first subcommand token.
		if leadingGlobalFlagConsumesNextToken(token) && positionalIndex < len(actualTokens) {
			next := actualTokens[positionalIndex]
			if next != "--" && !strings.HasPrefix(next, "-") && next != firstSubcommandToken {
				positionalIndex++
			}
		}
	}

	return positionalIndex
}

func leadingGlobalFlagConsumesNextToken(token string) bool {
	switch {
	case strings.HasPrefix(token, "--"):
		return !strings.Contains(token, "=")
	case len(token) == 2 && strings.HasPrefix(token, "-"):
		// Single short options (e.g. -C /path, -c key=value) often take a
		// separate value. Deliberately skip collapsed bundles like -abc.
		return true
	default:
		return false
	}
}

// SSHBlockedError is returned when an SSH command is blocked by policy.
type SSHBlockedError struct {
	Host          string
	RemoteCommand string
	Reason        string
}

func (e *SSHBlockedError) Error() string {
	if e.RemoteCommand != "" {
		return fmt.Sprintf("SSH command blocked: %s (host: %s, command: %s)", e.Reason, e.Host, e.RemoteCommand)
	}
	return fmt.Sprintf("SSH blocked: %s (host: %s)", e.Reason, e.Host)
}

// CheckSSHCommand checks if an SSH command is allowed by the configuration.
// Returns nil if allowed, or SSHBlockedError if blocked.
func CheckSSHCommand(command string, cfg *config.Config) error {
	if cfg == nil {
		cfg = config.Default()
	}

	// Check if SSH config is active (has any hosts configured)
	// If no SSH policy is configured, allow by default
	if len(cfg.SSH.AllowedHosts) == 0 && len(cfg.SSH.DeniedHosts) == 0 {
		return nil
	}

	parsed := extractShellCommands(command)
	for _, subCmd := range parsed.Commands {
		if err := checkSSHCommandTokens(subCmd.Tokens, cfg); err != nil {
			return err
		}
	}

	if parsed.DepthExceeded {
		return &SSHBlockedError{
			Reason: "command exceeded maximum wrapper/shell expansion depth",
		}
	}

	return nil
}

func checkSSHCommandTokens(tokens []string, cfg *config.Config) error {
	if len(cfg.SSH.AllowedHosts) == 0 && len(cfg.SSH.DeniedHosts) == 0 {
		return nil
	}

	host, remoteCmd, isSSH := parseSSHCommandTokens(tokens)
	if !isSSH {
		return nil
	}

	// Check host policy (denied then allowed)
	for _, pattern := range cfg.SSH.DeniedHosts {
		if config.MatchesHost(host, pattern) {
			return &SSHBlockedError{
				Host:          host,
				RemoteCommand: remoteCmd,
				Reason:        fmt.Sprintf("host matches denied pattern %q", pattern),
			}
		}
	}

	hostAllowed := false
	for _, pattern := range cfg.SSH.AllowedHosts {
		if config.MatchesHost(host, pattern) {
			hostAllowed = true
			break
		}
	}

	if len(cfg.SSH.AllowedHosts) > 0 && !hostAllowed {
		return &SSHBlockedError{
			Host:          host,
			RemoteCommand: remoteCmd,
			Reason:        "host not in allowedHosts",
		}
	}

	// If no remote command (interactive session), allow if host is allowed
	if remoteCmd == "" {
		return nil
	}

	return checkSSHRemoteCommand(host, remoteCmd, cfg)
}

// checkSSHRemoteCommand checks if a remote command is allowed by SSH policy.
// It parses the remote command with the shell AST parser and validates every
// extracted subcommand (including substitutions, subshells, and unwrapped launchers).
func checkSSHRemoteCommand(host, remoteCmd string, cfg *config.Config) error {
	parsed := extractShellCommands(remoteCmd)

	if parsed.DepthExceeded {
		return &SSHBlockedError{
			Host:          host,
			RemoteCommand: remoteCmd,
			Reason:        "remote command exceeded maximum wrapper/shell expansion depth",
		}
	}

	// In allowlist mode, fail closed on unparseable or non-simple shell syntax
	// (such as bare assignments or compound control-flow clauses) and on commands
	// with leading variable assignments.
	if !cfg.SSH.AllowAllCommands {
		if parsed.ParseError != nil {
			return &SSHBlockedError{
				Host:          host,
				RemoteCommand: remoteCmd,
				Reason:        fmt.Sprintf("failed to parse remote command: %v", parsed.ParseError),
			}
		}
		if parsed.HasNonSimple {
			return &SSHBlockedError{
				Host:          host,
				RemoteCommand: remoteCmd,
				Reason:        "remote command contains shell syntax not permitted in SSH allowlist mode",
			}
		}
		if len(parsed.Commands) == 0 {
			return &SSHBlockedError{
				Host:          host,
				RemoteCommand: remoteCmd,
				Reason:        "remote command contains no allowlisted command",
			}
		}
	}

	for _, subCmd := range parsed.Commands {
		if !cfg.SSH.AllowAllCommands && subCmd.HasAssignments {
			return &SSHBlockedError{
				Host:          host,
				RemoteCommand: remoteCmd,
				Reason:        fmt.Sprintf("command %q contains shell variable assignments not permitted in SSH allowlist mode", subCmd.Raw),
			}
		}
		if err := checkSSHSingleCommandTokens(host, subCmd.Tokens, subCmd.Raw, remoteCmd, cfg); err != nil {
			return err
		}
	}

	return nil
}

// checkSSHSingleCommandTokens checks a single tokenized SSH remote command against policy.
func checkSSHSingleCommandTokens(host string, tokens []string, subCmd, fullRemoteCmd string, cfg *config.Config) error {
	actualTokens := normalizeTokenSlice(tokens)
	if len(actualTokens) == 0 {
		return nil
	}

	// Check inherited global deny list first (if enabled)
	// User-defined global then default deny list
	if cfg.SSH.InheritDeny {
		for _, deny := range cfg.Command.Deny {
			if matchesTokenizedCommandRule(actualTokens, normalizeCommandTokens(deny)) {
				return &SSHBlockedError{
					Host:          host,
					RemoteCommand: fullRemoteCmd,
					Reason:        fmt.Sprintf("command %q matches inherited global deny %q", subCmd, deny),
				}
			}
		}

		if cfg.Command.UseDefaultDeniedCommands() {
			for _, deny := range config.DefaultDeniedCommands {
				if matchesTokenizedCommandRule(actualTokens, normalizeCommandTokens(deny)) {
					return &SSHBlockedError{
						Host:          host,
						RemoteCommand: fullRemoteCmd,
						Reason:        fmt.Sprintf("command %q matches inherited default deny %q", subCmd, deny),
					}
				}
			}
		}
	}

	// Check SSH-specific denied commands
	for _, deny := range cfg.SSH.DeniedCommands {
		if matchesTokenizedCommandRule(actualTokens, normalizeCommandTokens(deny)) {
			return &SSHBlockedError{
				Host:          host,
				RemoteCommand: fullRemoteCmd,
				Reason:        fmt.Sprintf("command %q matches ssh.deniedCommands %q", subCmd, deny),
			}
		}
	}

	// If allowAllCommands is true, we're in denylist mode - allow anything not denied
	if cfg.SSH.AllowAllCommands {
		return nil
	}

	// Allowlist mode: check if command is in allowedCommands
	if len(cfg.SSH.AllowedCommands) > 0 {
		for _, allow := range cfg.SSH.AllowedCommands {
			if matchesTokenizedCommandRule(actualTokens, normalizeCommandTokens(allow)) {
				return nil
			}
		}
		// Not in allowlist
		return &SSHBlockedError{
			Host:          host,
			RemoteCommand: fullRemoteCmd,
			Reason:        fmt.Sprintf("command %q not in ssh.allowedCommands", subCmd),
		}
	}

	// No allowedCommands configured and not in denylist mode = deny all remote commands
	return &SSHBlockedError{
		Host:          host,
		RemoteCommand: fullRemoteCmd,
		Reason:        "no ssh.allowedCommands configured (allowlist mode requires explicit commands)",
	}
}

// parseSSHCommand parses an SSH command and extracts the host and remote command.
// Returns (host, remoteCommand, isSSH).
func parseSSHCommand(command string) (string, string, bool) {
	command = strings.TrimSpace(command)
	if command == "" {
		return "", "", false
	}

	return parseSSHCommandTokens(tokenizeCommand(command))
}

func parseSSHCommandTokens(tokens []string) (string, string, bool) {
	if len(tokens) == 0 {
		return "", "", false
	}

	cmdName := filepath.Base(tokens[0])
	if cmdName != "ssh" {
		return "", "", false
	}

	// Parse SSH arguments to find host and command
	// SSH syntax: ssh [options] [user@]hostname [command]
	var host string
	var remoteCmd string
	skipNext := false
	endOfOpts := false

	for i := 1; i < len(tokens); i++ {
		if skipNext {
			skipNext = false
			continue
		}

		arg := tokens[i]

		if !endOfOpts && arg == "--" {
			endOfOpts = true
			continue
		}

		// Skip options that take arguments
		if !endOfOpts && (arg == "-p" || arg == "-l" || arg == "-i" || arg == "-o" ||
			arg == "-F" || arg == "-J" || arg == "-W" || arg == "-b" ||
			arg == "-c" || arg == "-D" || arg == "-E" || arg == "-e" ||
			arg == "-I" || arg == "-L" || arg == "-m" || arg == "-O" ||
			arg == "-Q" || arg == "-R" || arg == "-S" || arg == "-w") {
			skipNext = true
			continue
		}

		// Skip single-char options (like -v, -t, -n, etc.)
		if !endOfOpts && strings.HasPrefix(arg, "-") {
			continue
		}

		// First non-option argument is the host
		if host == "" {
			host = arg
			// Extract the hostname from user@host format
			if atIdx := strings.LastIndex(host, "@"); atIdx >= 0 {
				host = host[atIdx+1:]
			}
			continue
		}

		// Remaining arguments form the remote command
		remoteCmd = strings.Join(tokens[i:], " ")
		break
	}

	if host == "" {
		return "", "", false
	}

	return host, remoteCmd, true
}
