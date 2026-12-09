package sandbox

import (
	"bytes"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"mvdan.cc/sh/v3/syntax"
)

const (
	maxCommandExpandDepth = 16
	maxEnvSplitDepth      = 8
)

type extractedCommand struct {
	Tokens         []string
	Raw            string
	HasAssignments bool
}

type parsedShellCommands struct {
	Commands      []extractedCommand
	ParseError    error
	HasNonSimple  bool
	DepthExceeded bool
}

func mergeParsedShellCommands(dst *parsedShellCommands, src parsedShellCommands) {
	dst.Commands = append(dst.Commands, src.Commands...)
	if dst.ParseError == nil && src.ParseError != nil {
		dst.ParseError = src.ParseError
	}
	dst.HasNonSimple = dst.HasNonSimple || src.HasNonSimple
	dst.DepthExceeded = dst.DepthExceeded || src.DepthExceeded
}

type wrapperOptionSpec struct {
	// shortValueOpts are short flags that require a value (inline like -uFOO
	// or next arg like -u FOO).
	shortValueOpts string
	// shortOptionalValueOpts are short flags that take an optional inline value
	// (e.g. xargs -i or -i{}) and never consume the next argument.
	shortOptionalValueOpts string
	// shortBoolOpts are short flags that take no value and may be bundled.
	shortBoolOpts string
	// longValueOpts are long options (e.g. "--unset") that require a value
	// ("--unset=FOO" or "--unset FOO").
	longValueOpts map[string]bool
	// longOptionalValueOpts are long options that optionally take "=val"
	// and never consume the next argument.
	longOptionalValueOpts map[string]bool
	// longBoolOpts are long options that take no value.
	longBoolOpts map[string]bool
	// abortShortOpts and abortLongOpts abort unwrapping (no inner command is
	// executed, e.g. `command -v` or `ionice -p 1234`).
	abortShortOpts string
	abortLongOpts  map[string]bool
	// skipPositional is the number of positional arguments before the inner
	// command (e.g. timeout's DURATION, taskset's MASK, chrt's PRIORITY).
	skipPositional int
	// allowLeadingAssignments skips leading NAME=VALUE arguments after options.
	allowLeadingAssignments bool
	// allowBareDash treats a standalone "-" as an option flag.
	allowBareDash bool
}

var commandWrapperSpecs = map[string]wrapperOptionSpec{
	"command": {
		shortBoolOpts:  "p",
		abortShortOpts: "vV",
	},
	"builtin": {},
	"exec": {
		shortValueOpts: "a",
		shortBoolOpts:  "cl",
	},
	"nohup": {},
	"setsid": {
		shortBoolOpts: "cfw",
		longBoolOpts: map[string]bool{
			"--ctty": true,
			"--fork": true,
			"--wait": true,
		},
	},
	"timeout": {
		shortValueOpts: "ks",
		shortBoolOpts:  "fpv",
		longValueOpts: map[string]bool{
			"--kill-after": true,
			"--signal":     true,
		},
		longBoolOpts: map[string]bool{
			"--foreground":      true,
			"--preserve-status": true,
			"--verbose":         true,
		},
		skipPositional: 1,
	},
	"stdbuf": {
		shortValueOpts: "ioe",
		longValueOpts: map[string]bool{
			"--input":  true,
			"--output": true,
			"--error":  true,
		},
	},
	"time": {
		shortValueOpts: "fo",
		shortBoolOpts:  "apvqlh",
		longValueOpts: map[string]bool{
			"--format": true,
			"--output": true,
		},
		longBoolOpts: map[string]bool{
			"--append":      true,
			"--portability": true,
			"--quiet":       true,
			"--verbose":     true,
		},
	},
	"ionice": {
		shortValueOpts: "cn",
		shortBoolOpts:  "t",
		longValueOpts: map[string]bool{
			"--class":     true,
			"--classdata": true,
		},
		longBoolOpts: map[string]bool{
			"--ignore": true,
		},
		abortShortOpts: "pPu",
		abortLongOpts: map[string]bool{
			"--pid":  true,
			"--pgid": true,
			"--uid":  true,
		},
	},
	"chrt": {
		shortValueOpts: "TPD",
		shortBoolOpts:  "abdfiorRv",
		longValueOpts: map[string]bool{
			"--sched-runtime":  true,
			"--sched-period":   true,
			"--sched-deadline": true,
		},
		longBoolOpts: map[string]bool{
			"--all-tasks":     true,
			"--batch":         true,
			"--deadline":      true,
			"--fifo":          true,
			"--idle":          true,
			"--other":         true,
			"--rr":            true,
			"--reset-on-fork": true,
			"--verbose":       true,
		},
		abortShortOpts: "pm",
		abortLongOpts: map[string]bool{
			"--pid": true,
			"--max": true,
		},
		skipPositional: 1,
	},
	"taskset": {
		shortBoolOpts: "ac",
		longBoolOpts: map[string]bool{
			"--all-tasks": true,
			"--cpu-list":  true,
		},
		abortShortOpts: "p",
		abortLongOpts: map[string]bool{
			"--pid": true,
		},
		skipPositional: 1,
	},
	"sudo": {
		shortValueOpts: "CDghpRrtTUu",
		shortBoolOpts:  "ABbEHikKnNPSs",
		longValueOpts: map[string]bool{
			"--chdir":           true,
			"--close-from":      true,
			"--command-timeout": true,
			"--group":           true,
			"--host":            true,
			"--other-user":      true,
			"--prompt":          true,
			"--role":            true,
			"--type":            true,
			"--user":            true,
		},
		longOptionalValueOpts: map[string]bool{
			"--preserve-env": true,
		},
		longBoolOpts: map[string]bool{
			"--askpass":          true,
			"--background":       true,
			"--bell":             true,
			"--login":            true,
			"--no-update":        true,
			"--non-interactive":  true,
			"--preserve-groups":  true,
			"--remove-timestamp": true,
			"--reset-timestamp":  true,
			"--set-home":         true,
			"--shell":            true,
			"--stdin":            true,
		},
		abortShortOpts: "elvV",
		abortLongOpts: map[string]bool{
			"--edit":     true,
			"--list":     true,
			"--validate": true,
			"--version":  true,
		},
		allowLeadingAssignments: true,
	},
	"doas": {
		shortValueOpts: "Cu",
		shortBoolOpts:  "Lns",
	},
	"xargs": {
		shortValueOpts:         "adEIJLnPRsS",
		shortOptionalValueOpts: "eil",
		shortBoolOpts:          "0oprtx",
		longValueOpts: map[string]bool{
			"--arg-file":         true,
			"--delimiter":        true,
			"--max-args":         true,
			"--max-chars":        true,
			"--max-procs":        true,
			"--process-slot-var": true,
		},
		longOptionalValueOpts: map[string]bool{
			"--eof":       true,
			"--max-lines": true,
			"--replace":   true,
		},
		longBoolOpts: map[string]bool{
			"--exit":            true,
			"--interactive":     true,
			"--no-run-if-empty": true,
			"--null":            true,
			"--open-tty":        true,
			"--show-limits":     true,
			"--verbose":         true,
		},
	},
	"sshpass": {
		shortValueOpts: "fdpP",
		shortBoolOpts:  "ev",
		abortShortOpts: "hV",
		abortLongOpts: map[string]bool{
			"--help":    true,
			"--version": true,
		},
	},
}

var envWrapperSpec = wrapperOptionSpec{
	shortValueOpts: "uCPa",
	shortBoolOpts:  "i0v",
	longValueOpts: map[string]bool{
		"--unset": true,
		"--chdir": true,
		"--argv0": true,
	},
	longOptionalValueOpts: map[string]bool{
		"--block-signal":   true,
		"--default-signal": true,
		"--ignore-signal":  true,
	},
	longBoolOpts: map[string]bool{
		"--ignore-environment": true,
		"--null":               true,
		"--debug":              true,
	},
	allowLeadingAssignments: true,
	allowBareDash:           true,
}

// IsPureCDCommand reports whether command is strictly a single simple `cd`
// invocation with no command chains, redirections, backgrounding, variable
// assignments, or command/process substitutions.
func IsPureCDCommand(command string) bool {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return false
	}

	file, err := parseShellAST(trimmed)
	if err != nil || len(file.Stmts) != 1 {
		return false
	}

	stmt := file.Stmts[0]
	if stmt.Negated || stmt.Background || stmt.Coprocess || len(stmt.Redirs) > 0 {
		return false
	}

	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Assigns) > 0 || len(call.Args) == 0 {
		return false
	}

	if wordToArg(call.Args[0]) != "cd" {
		return false
	}

	hasSubst := false
	syntax.Walk(stmt, func(node syntax.Node) bool {
		switch node.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			hasSubst = true
			return false
		}
		return true
	})

	return !hasSubst
}

// ContainsCommandInvocation reports whether command invokes any executable
// (directly, via chains/subshells/substitutions, or through unwrapped
// command launchers) whose first argv token satisfies match.
// truncated is true when nested wrapper or shell expansion hit the depth cap,
// allowing security-sensitive callers to fail closed.
func ContainsCommandInvocation(command string, match func(executable string) bool) (matched bool, truncated bool) {
	if match == nil || strings.TrimSpace(command) == "" {
		return false, false
	}

	parsed := extractShellCommands(command)
	for _, cmd := range parsed.Commands {
		if len(cmd.Tokens) > 0 && match(cmd.Tokens[0]) {
			return true, parsed.DepthExceeded
		}
	}
	return false, parsed.DepthExceeded
}

func parseShellAST(command string) (*syntax.File, error) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err == nil {
		return file, nil
	}

	zshFile, zshErr := syntax.NewParser(syntax.Variant(syntax.LangZsh)).Parse(strings.NewReader(command), "")
	if zshErr == nil {
		return zshFile, nil
	}

	return nil, err
}

func extractShellCommands(command string) parsedShellCommands {
	return extractShellCommandsDepth(command, 0)
}

func extractShellCommandsDepth(command string, depth int) parsedShellCommands {
	command = strings.TrimSpace(command)
	if command == "" {
		return parsedShellCommands{}
	}
	if depth > maxCommandExpandDepth {
		return parsedShellCommands{DepthExceeded: true}
	}

	file, err := parseShellAST(command)
	if err != nil {
		return fallbackExtractShellCommands(command, err, depth)
	}

	var result parsedShellCommands
	syntax.Walk(file, func(node syntax.Node) bool {
		switch n := node.(type) {
		case *syntax.Stmt:
			if n.Background || n.Coprocess {
				result.HasNonSimple = true
			}
			switch n.Cmd.(type) {
			case nil:
				if len(n.Redirs) > 0 {
					result.HasNonSimple = true
				}
			case *syntax.CallExpr, *syntax.BinaryCmd:
				// Allowed in simple command chains and pipelines.
			default:
				result.HasNonSimple = true
			}
			return true

		case *syntax.CallExpr:
			if len(n.Args) == 0 {
				if len(n.Assigns) > 0 {
					result.HasNonSimple = true
				}
				return true
			}

			tokens := make([]string, 0, len(n.Args))
			for _, arg := range n.Args {
				tokens = append(tokens, wordToArg(arg))
			}

			result.Commands = append(result.Commands, extractedCommand{
				Tokens:         tokens,
				Raw:            formatCommandRaw(tokens),
				HasAssignments: len(n.Assigns) > 0,
			})
			mergeParsedShellCommands(&result, unwrapCommandArgv(tokens, depth))
			return true
		}
		return true
	})

	return result
}

func fallbackExtractShellCommands(command string, parseErr error, depth int) parsedShellCommands {
	result := parsedShellCommands{ParseError: parseErr}
	parts := fallbackSplitShellCommand(command)
	for _, part := range parts {
		tokens := tokenizeCommand(part)
		if len(tokens) == 0 {
			continue
		}
		// Strip leading KEY=VALUE assignments for denylist matching.
		hasAssigns := false
		for len(tokens) > 0 && isShellAssignmentToken(tokens[0]) {
			hasAssigns = true
			tokens = tokens[1:]
		}
		if len(tokens) == 0 {
			if hasAssigns {
				result.HasNonSimple = true
			}
			continue
		}
		result.Commands = append(result.Commands, extractedCommand{
			Tokens:         tokens,
			Raw:            formatCommandRaw(tokens),
			HasAssignments: hasAssigns,
		})
		mergeParsedShellCommands(&result, unwrapCommandArgv(tokens, depth))
	}
	return result
}

func fallbackSplitShellCommand(command string) []string {
	var commands []string
	var current strings.Builder
	var inSingleQuote, inDoubleQuote, escaped bool

	runes := []rune(command)
	for i := 0; i < len(runes); i++ {
		c := runes[i]

		if escaped {
			current.WriteRune(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingleQuote {
			current.WriteRune(c)
			escaped = true
			continue
		}
		if c == '\'' && !inDoubleQuote {
			inSingleQuote = !inSingleQuote
			current.WriteRune(c)
			continue
		}
		if c == '"' && !inSingleQuote {
			inDoubleQuote = !inDoubleQuote
			current.WriteRune(c)
			continue
		}
		if inSingleQuote || inDoubleQuote {
			current.WriteRune(c)
			continue
		}

		switch c {
		case '|':
			if s := strings.TrimSpace(current.String()); s != "" {
				commands = append(commands, s)
			}
			current.Reset()
			if i+1 < len(runes) && (runes[i+1] == '|' || runes[i+1] == '&') {
				i++
			}
		case '&':
			if s := strings.TrimSpace(current.String()); s != "" {
				commands = append(commands, s)
			}
			current.Reset()
			if i+1 < len(runes) && runes[i+1] == '&' {
				i++
			}
		case ';', '\n', '\r':
			if s := strings.TrimSpace(current.String()); s != "" {
				commands = append(commands, s)
			}
			current.Reset()
		default:
			current.WriteRune(c)
		}
	}

	if s := strings.TrimSpace(current.String()); s != "" {
		commands = append(commands, s)
	}
	return commands
}

func unwrapCommandArgv(argv []string, depth int) parsedShellCommands {
	if len(argv) == 0 {
		return parsedShellCommands{}
	}

	cmdName := filepath.Base(argv[0])

	if isShellName(cmdName) {
		if innerScript, ok := extractShellDashCCommand(cmdName, argv[1:]); ok {
			if depth >= maxCommandExpandDepth {
				return parsedShellCommands{DepthExceeded: true}
			}
			return extractShellCommandsDepth(innerScript, depth+1)
		}
		return parsedShellCommands{}
	}

	if cmdName == "eval" {
		args := argv[1:]
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) == 0 {
			return parsedShellCommands{}
		}
		if depth >= maxCommandExpandDepth {
			return parsedShellCommands{DepthExceeded: true}
		}
		return extractShellCommandsDepth(strings.Join(args, " "), depth+1)
	}

	var inner []string
	var ok bool
	var depthExceeded bool
	switch cmdName {
	case "env":
		inner, ok, depthExceeded = unwrapEnvArgv(argv[1:], 0)
	case "nice":
		inner, ok = unwrapNiceArgv(argv[1:])
	default:
		spec, exists := commandWrapperSpecs[cmdName]
		if !exists {
			return parsedShellCommands{}
		}
		inner, ok = unwrapBySpec(argv[1:], spec)
	}

	if depthExceeded {
		return parsedShellCommands{DepthExceeded: true}
	}
	if !ok || len(inner) == 0 {
		return parsedShellCommands{}
	}
	if depth >= maxCommandExpandDepth {
		return parsedShellCommands{DepthExceeded: true}
	}

	result := parsedShellCommands{
		Commands: []extractedCommand{
			{
				Tokens: inner,
				Raw:    formatCommandRaw(inner),
			},
		},
	}
	mergeParsedShellCommands(&result, unwrapCommandArgv(inner, depth+1))
	return result
}

func isShellName(name string) bool {
	switch name {
	case "sh", "bash", "zsh", "ksh", "dash", "fish":
		return true
	default:
		return false
	}
}

// extractShellDashCCommand extracts the command string passed to `<shell> -c`
// (or `fish --command`), handling option bundles like `-lc` and option-taking
// flags like `--rcfile <file>` or `-o <opt>` before the command string.
func extractShellDashCCommand(shellName string, args []string) (string, bool) {
	seenDashC := false
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if arg == "-" || arg == "+" {
			i++
			break
		}
		if !strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "+") {
			break
		}

		// Fish supports --command=<cmd> / --command <cmd>
		if shellName == "fish" {
			if strings.HasPrefix(arg, "--command=") {
				return strings.TrimPrefix(arg, "--command="), true
			}
			if arg == "--command" {
				if i+1 < len(args) {
					return args[i+1], true
				}
				return "", false
			}
		}

		if strings.HasPrefix(arg, "--") {
			if arg == "--rcfile" || arg == "--init-file" {
				i += 2
				continue
			}
			i++
			continue
		}

		// Short options starting with "-" or "+".
		// -o/+o and -O/+O take an option name as the next argument (when at the end
		// of the flag token).
		if arg == "-o" || arg == "+o" || arg == "-O" || arg == "+O" {
			i += 2
			continue
		}

		if strings.HasPrefix(arg, "-") {
			flags := arg[1:]
			consumesNext := false
			for j := 0; j < len(flags); j++ {
				ch := flags[j]
				if ch == 'c' {
					seenDashC = true
				}
				if ch == 'o' || ch == 'O' {
					if j == len(flags)-1 {
						consumesNext = true
					}
					break
				}
			}
			if consumesNext {
				i += 2
				continue
			}
		}

		i++
	}

	if !seenDashC || i >= len(args) {
		return "", false
	}
	return args[i], true
}

func unwrapEnvArgv(args []string, splitDepth int) ([]string, bool, bool) {
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if arg == "-" {
			i++
			continue
		}
		if !strings.HasPrefix(arg, "-") {
			break
		}

		// Handle -S / --split-string by splitting its argument and splicing it
		// before the remaining env arguments.
		if arg == "-S" || arg == "--split-string" {
			if i+1 >= len(args) {
				return nil, false, false
			}
			if splitDepth >= maxEnvSplitDepth {
				return nil, false, true
			}
			splitTokens := splitEnvString(args[i+1])
			combined := make([]string, 0, len(splitTokens)+len(args)-(i+2))
			combined = append(combined, splitTokens...)
			combined = append(combined, args[i+2:]...)
			return unwrapEnvArgv(combined, splitDepth+1)
		}
		if strings.HasPrefix(arg, "--split-string=") {
			if splitDepth >= maxEnvSplitDepth {
				return nil, false, true
			}
			splitTokens := splitEnvString(strings.TrimPrefix(arg, "--split-string="))
			combined := make([]string, 0, len(splitTokens)+len(args)-(i+1))
			combined = append(combined, splitTokens...)
			combined = append(combined, args[i+1:]...)
			return unwrapEnvArgv(combined, splitDepth+1)
		}
		if strings.HasPrefix(arg, "-S") && len(arg) > 2 {
			if splitDepth >= maxEnvSplitDepth {
				return nil, false, true
			}
			splitTokens := splitEnvString(arg[2:])
			combined := make([]string, 0, len(splitTokens)+len(args)-(i+1))
			combined = append(combined, splitTokens...)
			combined = append(combined, args[i+1:]...)
			return unwrapEnvArgv(combined, splitDepth+1)
		}

		if strings.HasPrefix(arg, "--") {
			next, ok := advanceLongOption(args, i, envWrapperSpec)
			if !ok {
				return nil, false, false
			}
			if next == i {
				break
			}
			i = next
			continue
		}

		// Check bundled short options that end with -S (e.g. -iS 'git push').
		flags := arg[1:]
		if sIdx := strings.IndexByte(flags, 'S'); sIdx >= 0 {
			allPrefixValid := true
			for j := 0; j < sIdx; j++ {
				if !strings.ContainsRune(envWrapperSpec.shortBoolOpts, rune(flags[j])) {
					allPrefixValid = false
					break
				}
			}
			if allPrefixValid {
				var payload string
				restIdx := i + 1
				if sIdx+1 < len(flags) {
					payload = flags[sIdx+1:]
				} else {
					if i+1 >= len(args) {
						return nil, false, false
					}
					payload = args[i+1]
					restIdx = i + 2
				}
				if splitDepth >= maxEnvSplitDepth {
					return nil, false, true
				}
				splitTokens := splitEnvString(payload)
				combined := make([]string, 0, len(splitTokens)+len(args)-restIdx)
				combined = append(combined, splitTokens...)
				combined = append(combined, args[restIdx:]...)
				return unwrapEnvArgv(combined, splitDepth+1)
			}
		}

		next, ok := advanceShortOption(args, i, envWrapperSpec)
		if !ok {
			return nil, false, false
		}
		if next == i {
			break
		}
		i = next
	}

	for i < len(args) && isShellAssignmentToken(args[i]) {
		i++
	}
	if i >= len(args) {
		return nil, false, false
	}
	return args[i:], true, false
}

func splitEnvString(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	file, err := parseShellAST("env " + s)
	if err == nil && len(file.Stmts) == 1 {
		if call, ok := file.Stmts[0].Cmd.(*syntax.CallExpr); ok && len(call.Args) > 1 {
			tokens := make([]string, 0, len(call.Args)-1)
			for _, arg := range call.Args[1:] {
				tokens = append(tokens, wordToArg(arg))
			}
			return tokens
		}
	}
	return tokenizeCommand(s)
}

func unwrapNiceArgv(args []string) ([]string, bool) {
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if arg == "-n" || arg == "--adjustment" {
			if i+1 >= len(args) {
				return nil, false
			}
			i += 2
			continue
		}
		if strings.HasPrefix(arg, "--adjustment=") {
			i++
			continue
		}
		if strings.HasPrefix(arg, "-n") && len(arg) > 2 {
			i++
			continue
		}
		// Legacy numeric priority forms: -10, +10, --10 (negative increment -10).
		if isLegacyNiceIncrement(arg) {
			i++
			continue
		}
		break
	}
	if i >= len(args) {
		return nil, false
	}
	return args[i:], true
}

func isLegacyNiceIncrement(arg string) bool {
	if len(arg) < 2 {
		return false
	}
	rest := ""
	switch {
	case strings.HasPrefix(arg, "--"):
		rest = arg[2:]
	case arg[0] == '-' || arg[0] == '+':
		rest = arg[1:]
	default:
		return false
	}
	if rest == "" {
		return false
	}
	for j := 0; j < len(rest); j++ {
		if rest[j] < '0' || rest[j] > '9' {
			return false
		}
	}
	return true
}

func unwrapBySpec(args []string, spec wrapperOptionSpec) ([]string, bool) {
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if arg == "-" {
			if spec.allowBareDash {
				i++
				continue
			}
			break
		}
		if !strings.HasPrefix(arg, "-") {
			break
		}

		if strings.HasPrefix(arg, "--") {
			next, ok := advanceLongOption(args, i, spec)
			if !ok {
				return nil, false
			}
			if next == i {
				break
			}
			i = next
			continue
		}

		next, ok := advanceShortOption(args, i, spec)
		if !ok {
			return nil, false
		}
		if next == i {
			break
		}
		i = next
	}

	if spec.allowLeadingAssignments {
		for i < len(args) && isShellAssignmentToken(args[i]) {
			i++
		}
	}

	i += spec.skipPositional
	if i >= len(args) {
		return nil, false
	}
	return args[i:], true
}

// advanceLongOption inspects args[i] (which starts with "--").
// Returns (nextIndex, true) on a recognized option, (i, true) on an unknown
// option (stop parsing), or (0, false) when an abort option or missing value
// means there is no inner command to unwrap.
func advanceLongOption(args []string, i int, spec wrapperOptionSpec) (int, bool) {
	arg := args[i]
	name := arg
	hasEquals := false
	if eqIdx := strings.IndexByte(arg, '='); eqIdx >= 0 {
		name = arg[:eqIdx]
		hasEquals = true
	}

	if spec.abortLongOpts[name] {
		return 0, false
	}
	if spec.longValueOpts[name] {
		if hasEquals {
			return i + 1, true
		}
		if i+1 >= len(args) {
			return 0, false
		}
		return i + 2, true
	}
	if spec.longOptionalValueOpts[name] {
		return i + 1, true
	}
	if spec.longBoolOpts[name] && !hasEquals {
		return i + 1, true
	}
	return i, true
}

// advanceShortOption inspects args[i] (which starts with a single "-").
// Returns (nextIndex, true) on recognized short flag(s), (i, true) on an unknown
// flag (stop parsing), or (0, false) when an abort flag or missing value means
// there is no inner command to unwrap.
func advanceShortOption(args []string, i int, spec wrapperOptionSpec) (int, bool) {
	flags := args[i][1:]
	for j := 0; j < len(flags); j++ {
		ch := rune(flags[j])
		if strings.ContainsRune(spec.abortShortOpts, ch) {
			return 0, false
		}
		if strings.ContainsRune(spec.shortValueOpts, ch) {
			if j+1 < len(flags) {
				// Inline value (e.g. -oL, -uFOO)
				return i + 1, true
			}
			if i+1 >= len(args) {
				return 0, false
			}
			return i + 2, true
		}
		if strings.ContainsRune(spec.shortOptionalValueOpts, ch) {
			// Consumes any trailing inline value, never the next argument.
			return i + 1, true
		}
		if strings.ContainsRune(spec.shortBoolOpts, ch) {
			continue
		}
		// Unknown short option; stop scanning options.
		return i, true
	}
	return i + 1, true
}

func isShellAssignmentToken(token string) bool {
	eqIdx := strings.IndexByte(token, '=')
	if eqIdx <= 0 {
		return false
	}
	name := token[:eqIdx]
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && c != '_' {
				return false
			}
		} else {
			if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
				return false
			}
		}
	}
	return true
}

func wordToArg(word *syntax.Word) string {
	if word == nil {
		return ""
	}
	var buf strings.Builder
	for _, part := range word.Parts {
		writeWordPart(&buf, part, false)
	}
	return buf.String()
}

func writeWordPart(buf *strings.Builder, part syntax.WordPart, inDoubleQuote bool) {
	switch p := part.(type) {
	case *syntax.Lit:
		buf.WriteString(unescapeShellLit(p.Value, inDoubleQuote))
	case *syntax.SglQuoted:
		if p.Dollar {
			buf.WriteString(unescapeANSIC(p.Value))
		} else {
			buf.WriteString(p.Value)
		}
	case *syntax.DblQuoted:
		for _, inner := range p.Parts {
			writeWordPart(buf, inner, true)
		}
	default:
		var rendered bytes.Buffer
		if err := syntax.NewPrinter().Print(&rendered, part); err == nil {
			buf.WriteString(rendered.String())
		}
	}
}

func unescapeShellLit(s string, inDoubleQuote bool) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var buf strings.Builder
	buf.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			buf.WriteByte(s[i])
			continue
		}
		if i+1 >= len(s) {
			buf.WriteByte('\\')
			break
		}
		next := s[i+1]
		if next == '\n' {
			// Escaped newline is a line continuation in both unquoted and double-quoted contexts.
			i++
			continue
		}
		if inDoubleQuote {
			switch next {
			case '"', '\\', '$', '`':
				buf.WriteByte(next)
				i++
			default:
				buf.WriteByte('\\')
			}
			continue
		}
		buf.WriteByte(next)
		i++
	}
	return buf.String()
}

func unescapeANSIC(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var buf strings.Builder
	buf.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			buf.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'a':
			buf.WriteByte('\a')
		case 'b':
			buf.WriteByte('\b')
		case 'e', 'E':
			buf.WriteByte(0x1b)
		case 'f':
			buf.WriteByte('\f')
		case 'n':
			buf.WriteByte('\n')
		case 'r':
			buf.WriteByte('\r')
		case 't':
			buf.WriteByte('\t')
		case 'v':
			buf.WriteByte('\v')
		case '\\', '\'', '"', '?':
			buf.WriteByte(s[i])
		case 'x':
			val, consumed := parseHexEscape(s[i+1:], 2)
			if consumed > 0 && val <= 0xff {
				buf.WriteByte(byte(val))
				i += consumed
			} else {
				buf.WriteString(`\x`)
			}
		case 'u':
			val, consumed := parseHexEscape(s[i+1:], 4)
			if consumed > 0 && val <= utf8.MaxRune && utf8.ValidRune(rune(val)) {
				buf.WriteRune(rune(val))
				i += consumed
			} else {
				buf.WriteString(`\u`)
			}
		case 'U':
			val, consumed := parseHexEscape(s[i+1:], 8)
			if consumed > 0 && val <= utf8.MaxRune && utf8.ValidRune(rune(val)) {
				buf.WriteRune(rune(val))
				i += consumed
			} else {
				buf.WriteString(`\U`)
			}
		case 'c':
			if i+1 < len(s) {
				i++
				buf.WriteByte(s[i] & 0x1f)
			}
		case '0', '1', '2', '3', '4', '5', '6', '7':
			end := i + 1
			for end < len(s) && end-i < 3 && s[end] >= '0' && s[end] <= '7' {
				end++
			}
			val, err := strconv.ParseUint(s[i:end], 8, 32)
			if err == nil {
				buf.WriteByte(byte(val & 0xff))
				i = end - 1
			}
		default:
			buf.WriteByte('\\')
			buf.WriteByte(s[i])
		}
	}
	return buf.String()
}

func parseHexEscape(s string, maxDigits int) (uint64, int) {
	n := 0
	for n < len(s) && n < maxDigits && isHexDigit(s[n]) {
		n++
	}
	if n == 0 {
		return 0, 0
	}
	val, err := strconv.ParseUint(s[:n], 16, 64)
	if err != nil {
		return 0, 0
	}
	return val, n
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func formatCommandRaw(tokens []string) string {
	return strings.Join(tokens, " ")
}
