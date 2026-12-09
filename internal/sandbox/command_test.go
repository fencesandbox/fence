package sandbox

import (
	"slices"
	"strings"
	"testing"

	"github.com/fencesandbox/fence/internal/config"
)

func TestCheckCommand_BasicDeny(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"git push", "rm -rf"},
			UseDefaults: boolPtr(false), // Disable defaults for cleaner testing
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		blockPrefix string
	}{
		// Exact matches
		{"git push", true, "git push"},
		{"rm -rf", true, "rm -rf"},

		// Prefix matches
		{"git push origin main", true, "git push"},
		{"rm -rf /", true, "rm -rf"},
		{"rm -rf .", true, "rm -rf"},

		// Should NOT match
		{"git status", false, ""},
		{"git pull", false, ""},
		{"rm file.txt", false, ""},
		{"rm -r dir", false, ""},
		{"echo git push", false, ""}, // git push is an argument, not a command
	}

	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock {
				if err == nil {
					t.Errorf("expected command %q to be blocked", tt.command)
					return
				}
				blocked, ok := err.(*CommandBlockedError)
				if !ok {
					t.Errorf("expected CommandBlockedError, got %T", err)
					return
				}
				if blocked.BlockedPrefix != tt.blockPrefix {
					t.Errorf("expected block prefix %q, got %q", tt.blockPrefix, blocked.BlockedPrefix)
				}
			} else if err != nil {
				t.Errorf("expected command %q to be allowed, got error: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_Allow(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"git push"},
			Allow:       []string{"git push origin docs"},
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
	}{
		// Allowed by explicit allow rule
		{"git push origin docs", false},
		{"git push origin docs --force", false},

		// Still blocked (not in allow list)
		{"git push origin main", true},
		{"git push", true},
	}

	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected command %q to be allowed, got error: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_DefaultDenyList(t *testing.T) {
	// Test with defaults enabled (nil = true)
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{},
			UseDefaults: nil, // defaults to true
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
	}{
		// Default denied commands
		{"shutdown", true},
		{"shutdown -h now", true},
		{"reboot", true},
		{"halt", true},
		{"insmod malicious.ko", true},
		{"rmmod module", true},
		{"mkfs.ext4 /dev/sda1", true},

		// Normal commands should be allowed
		{"ls", false},
		{"git status", false},
		{"npm install", false},
	}

	for _, tt := range tests {
		t.Run(tt.command, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock {
				if err == nil {
					t.Errorf("expected command %q to be blocked by defaults", tt.command)
					return
				}
				blocked, ok := err.(*CommandBlockedError)
				if !ok {
					t.Errorf("expected CommandBlockedError, got %T", err)
					return
				}
				if !blocked.IsDefault {
					t.Errorf("expected IsDefault=true for default deny list")
				}
			} else if err != nil {
				t.Errorf("expected command %q to be allowed, got error: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_DisableDefaults(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{},
			UseDefaults: boolPtr(false),
		},
	}

	// When defaults disabled, "shutdown" should be allowed
	err := CheckCommand("shutdown", cfg)
	if err != nil {
		t.Errorf("expected 'shutdown' to be allowed when defaults disabled, got: %v", err)
	}
}

func TestCheckCommand_ChainedCommands(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"git push"},
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Chained with &&
		{"ls && git push", true, "git push in && chain"},
		{"git push && ls", true, "git push at start of && chain"},
		{"ls && echo hello && git push origin main", true, "git push at end of && chain"},

		// Chained with ||
		{"ls || git push", true, "git push in || chain"},
		{"git status || git push", true, "git push after ||"},

		// Chained with ;
		{"ls; git push", true, "git push after semicolon"},
		{"git push; ls", true, "git push before semicolon"},

		// Chained with |
		{"echo hello | git push", true, "git push in pipe"},
		{"git status | grep something", false, "no git push in pipe"},

		// Multiple operators
		{"ls && echo hi || git push", true, "git push in mixed chain"},
		{"ls; pwd; git push origin main", true, "git push in semicolon chain"},

		// Safe chains
		{"ls && pwd", false, "safe commands only"},
		{"git status | grep branch", false, "safe git command in pipe"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected command %q to be allowed, got error: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_NestedShellInvocation(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"git push"},
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// bash -c patterns
		{`bash -c "git push"`, true, "bash -c with git push"},
		{`bash -c 'git push origin main'`, true, "bash -c single quotes"},
		{`sh -c "git push"`, true, "sh -c with git push"},
		{`zsh -c "git push"`, true, "zsh -c with git push"},

		// bash -c with chained commands
		{`bash -c "ls && git push"`, true, "bash -c with chained git push"},
		{`sh -c 'git status; git push'`, true, "sh -c semicolon chain"},

		// Safe bash -c
		{`bash -c "git status"`, false, "bash -c with safe command"},
		{`bash -c 'ls && pwd'`, false, "bash -c with safe chain"},

		// bash -lc (login shell)
		{`bash -lc "git push"`, true, "bash -lc with git push"},

		// Full path to shell
		{`/bin/bash -c "git push"`, true, "full path bash -c"},
		{`/usr/bin/zsh -c 'git push origin main'`, true, "full path zsh -c"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected command %q to be allowed, got error: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_PathNormalization(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"git push"},
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Full paths should be normalized
		{"/usr/bin/git push", true, "full path git"},
		{"/usr/local/bin/git push origin main", true, "full path git with args"},

		// Relative paths
		{"./git push", true, "relative path git"},
		{"../bin/git push", true, "relative parent path git"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected command %q to be allowed, got error: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_QuotedArguments(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"git push"},
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Quotes shouldn't affect matching
		{`git push "origin" "main"`, true, "double quoted args"},
		{`git push 'origin' 'main'`, true, "single quoted args"},

		// "git push" as a string argument to another command should NOT block
		{`echo "git push"`, false, "git push as echo argument"},
		{`grep "git push" log.txt`, false, "git push in grep pattern"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected command %q to be allowed, got error: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_EdgeCases(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"rm -rf"},
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Empty command
		{"", false, "empty command"},
		{"   ", false, "whitespace only"},

		// Command that's a prefix of blocked command
		{"rm", false, "rm alone"},
		{"rm -r", false, "rm -r (not -rf)"},
		{"rm -f", false, "rm -f (not -rf)"},
		{"rm -rf", true, "rm -rf exact"},
		{"rm -rf /", true, "rm -rf with path"},

		// Similar but different
		{"rmdir", false, "rmdir (different command)"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected command %q to be allowed, got error: %v", tt.command, err)
			}
		})
	}
}

func TestParseShellCommand(t *testing.T) {
	tests := []struct {
		input    string
		expected []string
	}{
		{"ls", []string{"ls"}},
		{"ls && pwd", []string{"ls", "pwd"}},
		{"ls || pwd", []string{"ls", "pwd"}},
		{"ls; pwd", []string{"ls", "pwd"}},
		{"ls | grep foo", []string{"ls", "grep foo"}},
		{"ls && pwd || echo fail; date", []string{"ls", "pwd", "echo fail", "date"}},

		// Quoted arguments keep delimiters inside a single command
		{`echo "hello && world"`, []string{`echo hello && world`}},
		{`echo 'a; b'`, []string{`echo a; b`}},

		// Parentheses (subshells) are unwrapped into their constituent commands
		{"(ls && pwd)", []string{"ls", "pwd"}},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := parseShellCommand(tt.input)
			if !slices.Equal(result, tt.expected) {
				t.Fatalf("parseShellCommand(%q) = %#v, want %#v", tt.input, result, tt.expected)
			}
		})
	}
}

func TestNormalizeCommand(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"git push", "git push"},
		{"/usr/bin/git push", "git push"},
		{"/usr/local/bin/git push origin main", "git push origin main"},
		{"./script.sh arg1 arg2", "script.sh arg1 arg2"},
		{"  git   push  ", "git push"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := normalizeCommand(tt.input)
			if result != tt.expected {
				t.Errorf("normalizeCommand(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestMatchesPrefix(t *testing.T) {
	tests := []struct {
		command  string
		prefix   string
		expected bool
	}{
		// Basic prefix matching
		{"git push", "git push", true},
		{"git push origin main", "git push", true},
		{"git pushall", "git push", false}, // "pushall" is different word
		{"git status", "git push", false},
		{"gitpush", "git push", false},

		// Equals suffix matching (for commands like "dd if=", "mkfs.ext4 -t", etc.)
		{"dd if=/dev/zero", "dd if=", true},
		{"dd of=/tmp/file", "dd of=", true},
		{"dd if=/dev/zero of=/tmp/file", "dd if=", true},
		{"dd of=/tmp/file if=/dev/zero", "dd if=", true}, // if= can appear later
		{"dd of=/tmp/file if=/dev/zero", "dd of=", true}, // of= can come first too
		{"dd if=", "dd if=", true},                       // exact match
		{"git push --force", "git push", true},

		// Leading global flags before the first subcommand token are ignored.
		{"docker --debug run --privileged", "docker run --privileged", true},
		{"docker --context=prod run --privileged", "docker run --privileged", true},
		{"docker --context prod run --privileged", "docker run --privileged", true},
		{"git -C /tmp push", "git push", true},
		{"git -c color.ui=always push", "git push", true},
		{"git -p push", "git push", true},

		// We intentionally do not make all arguments order-insensitive.
		{"docker run --name test --privileged", "docker run --privileged", false},
		{"docker foo run --privileged", "docker run --privileged", false},
		{"git /tmp push", "git push", false},
		{"/usr/bin/git push", "/usr/bin/git push", true},

		// False negatives for equals suffix
		{"dd if /dev/zero", "dd if=", false},      // space instead of equals
		{"ddx=/path", "dd=", false},               // different command
		{"dd iflag=direct", "dd if=", false},      // different parameter
		{"dd oflag=sync", "dd of=", false},        // different parameter
		{"sudo dd if=/dev/zero", "dd if=", false}, // different base command
	}

	for _, tt := range tests {
		t.Run(tt.command+"_vs_"+tt.prefix, func(t *testing.T) {
			result := matchesPrefix(tt.command, tt.prefix)
			if result != tt.expected {
				t.Errorf("matchesPrefix(%q, %q) = %v, want %v", tt.command, tt.prefix, result, tt.expected)
			}
		})
	}
}

// boolPtr returns a pointer to a bool value.
func boolPtr(b bool) *bool {
	return &b
}

func TestParseSSHCommand(t *testing.T) {
	tests := []struct {
		command   string
		wantHost  string
		wantCmd   string
		wantIsSSH bool
		desc      string
	}{
		// Basic SSH commands
		{`ssh server1.example.com`, "server1.example.com", "", true, "simple host"},
		{`ssh user@server1.example.com`, "server1.example.com", "", true, "user@host"},
		{`ssh server1.example.com ls -la`, "server1.example.com", "ls -la", true, "host with command"},
		{`ssh user@server1.example.com "cat /var/log/app.log"`, "server1.example.com", `cat /var/log/app.log`, true, "user@host with quoted command"},

		// SSH with options
		{`ssh -p 2222 server1.example.com`, "server1.example.com", "", true, "with port option"},
		{`ssh -i ~/.ssh/key server1.example.com ls`, "server1.example.com", "ls", true, "with identity file"},
		{`ssh -v -t server1.example.com`, "server1.example.com", "", true, "with flags"},
		{`ssh -o StrictHostKeyChecking=no server1.example.com`, "server1.example.com", "", true, "with -o option"},

		// Full path to ssh
		{`/usr/bin/ssh server1.example.com ls`, "server1.example.com", "ls", true, "full path ssh"},

		// Not SSH commands
		{`ls -la`, "", "", false, "not ssh"},
		{`sshpass -p password ssh server`, "", "", false, "sshpass wrapper"},
		{`echo ssh server`, "", "", false, "ssh as argument"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			host, cmd, isSSH := parseSSHCommand(tt.command)
			if isSSH != tt.wantIsSSH {
				t.Errorf("parseSSHCommand(%q) isSSH = %v, want %v", tt.command, isSSH, tt.wantIsSSH)
			}
			if host != tt.wantHost {
				t.Errorf("parseSSHCommand(%q) host = %q, want %q", tt.command, host, tt.wantHost)
			}
			if cmd != tt.wantCmd {
				t.Errorf("parseSSHCommand(%q) cmd = %q, want %q", tt.command, cmd, tt.wantCmd)
			}
		})
	}
}

func TestCheckSSHCommand_HostPolicy(t *testing.T) {
	cfg := &config.Config{
		SSH: config.SSHConfig{
			AllowedHosts: []string{"*.example.com", "prod-*"},
			DeniedHosts:  []string{"prod-db.example.com"},
		},
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Allowed hosts
		{`ssh server1.example.com`, false, "allowed by wildcard"},
		{`ssh api.example.com`, false, "allowed subdomain"},
		{`ssh prod-web-01`, false, "allowed by prod-* pattern"},

		// Denied hosts
		{`ssh prod-db.example.com`, true, "explicitly denied"},

		// Not in allowlist
		{`ssh other.domain.com`, true, "not in allowedHosts"},
		{`ssh dev-server`, true, "not matching any pattern"},

		// Non-SSH commands (should pass through)
		{`ls -la`, false, "not an SSH command"},
		{`curl https://example.com`, false, "not an SSH command"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckSSHCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected SSH command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected SSH command %q to be allowed, got: %v", tt.command, err)
			}
		})
	}
}

func TestCheckSSHCommand_AllowlistMode(t *testing.T) {
	cfg := &config.Config{
		SSH: config.SSHConfig{
			AllowedHosts:    []string{"*.example.com"},
			AllowedCommands: []string{"ls", "cat", "grep", "tail -f"},
		},
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Allowed commands
		{`ssh server.example.com ls`, false, "ls allowed"},
		{`ssh server.example.com ls -la /var/log`, false, "ls with args"},
		{`ssh server.example.com cat /etc/hosts`, false, "cat allowed"},
		{`ssh server.example.com grep error /var/log/app.log`, false, "grep allowed"},
		{`ssh server.example.com tail -f /var/log/app.log`, false, "tail -f allowed"},

		// Not in allowlist
		{`ssh server.example.com rm -rf /tmp/cache`, true, "rm not in allowlist"},
		{`ssh server.example.com chmod 777 /tmp`, true, "chmod not in allowlist"},
		{`ssh server.example.com shutdown now`, true, "shutdown not in allowlist"},
		{`ssh server.example.com tail /var/log/app.log`, true, "tail without -f not allowed"},

		// Interactive session (no command) - should be allowed
		{`ssh server.example.com`, false, "interactive session allowed"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckSSHCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected SSH command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected SSH command %q to be allowed, got: %v", tt.command, err)
			}
		})
	}
}

func TestCheckSSHCommand_DenylistMode(t *testing.T) {
	cfg := &config.Config{
		SSH: config.SSHConfig{
			AllowedHosts:     []string{"*.example.com"},
			AllowAllCommands: true, // denylist mode
			DeniedCommands:   []string{"rm -rf", "shutdown", "chmod"},
		},
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Allowed (not in denylist)
		{`ssh server.example.com ls -la`, false, "ls allowed"},
		{`ssh server.example.com cat /etc/hosts`, false, "cat allowed"},
		{`ssh server.example.com rm file.txt`, false, "rm single file allowed"},
		{`ssh server.example.com apt-get update`, false, "apt-get allowed"},

		// Denied
		{`ssh server.example.com rm -rf /tmp/cache`, true, "rm -rf denied"},
		{`ssh server.example.com shutdown now`, true, "shutdown denied"},
		{`ssh server.example.com chmod 777 /tmp`, true, "chmod denied"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckSSHCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected SSH command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected SSH command %q to be allowed, got: %v", tt.command, err)
			}
		})
	}
}

func TestCheckSSHCommand_InheritDeny(t *testing.T) {
	cfg := &config.Config{
		SSH: config.SSHConfig{
			AllowedHosts:     []string{"*.example.com"},
			AllowAllCommands: true, // denylist mode
			InheritDeny:      true, // inherit global denies
		},
		Command: config.CommandConfig{
			Deny:        []string{"git push", "npm publish"},
			UseDefaults: boolPtr(true), // include default denies like shutdown
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Inherited from global deny
		{`ssh server.example.com git push origin main`, true, "git push from global deny"},
		{`ssh server.example.com npm publish`, true, "npm publish from global deny"},

		// Inherited from default deny list
		{`ssh server.example.com shutdown now`, true, "shutdown from default deny"},
		{`ssh server.example.com reboot`, true, "reboot from default deny"},

		// Allowed (not in any deny list)
		{`ssh server.example.com ls -la`, false, "ls allowed"},
		{`ssh server.example.com git status`, false, "git status allowed"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckSSHCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected SSH command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected SSH command %q to be allowed, got: %v", tt.command, err)
			}
		})
	}
}

func TestCheckSSHCommand_NoSSHConfig(t *testing.T) {
	// No SSH policy configured - all SSH commands should pass through
	cfg := &config.Config{
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command string
		desc    string
	}{
		{`ssh server.example.com rm -rf /`, "dangerous command allowed when no SSH policy"},
		{`ssh any-host.com shutdown`, "any host allowed"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckSSHCommand(tt.command, cfg)
			if err != nil {
				t.Errorf("expected SSH command %q to be allowed (no SSH policy), got: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_IntegratesSSH(t *testing.T) {
	// Test that CheckCommand also checks SSH policies
	cfg := &config.Config{
		SSH: config.SSHConfig{
			AllowedHosts:    []string{"*.example.com"},
			AllowedCommands: []string{"ls", "cat"},
		},
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Via CheckCommand, SSH policy should be enforced
		{`ssh server.example.com ls`, false, "allowed SSH command"},
		{`ssh server.example.com rm -rf /`, true, "blocked SSH command"},
		{`ssh other.com ls`, true, "blocked host"},

		// Non-SSH commands unaffected
		{`ls -la`, false, "local ls allowed"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected command %q to be allowed, got: %v", tt.command, err)
			}
		})
	}
}

func TestCheckSSHCommand_CommandChaining(t *testing.T) {
	// Test that command chaining doesn't bypass allow/deny rules
	cfg := &config.Config{
		SSH: config.SSHConfig{
			AllowedHosts:    []string{"*.example.com"},
			AllowedCommands: []string{"ls", "cat", "git status"},
		},
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Chaining should NOT bypass allowlist
		{`ssh server.example.com "ls && rm -rf /"`, true, "ls allowed but rm -rf not"},
		{`ssh server.example.com "git status && rm -rf /"`, true, "git status allowed but rm -rf not"},
		{`ssh server.example.com "cat file; shutdown"`, true, "cat allowed but shutdown not"},
		{`ssh server.example.com "ls | xargs rm"`, true, "ls allowed but rm not"},
		{`ssh server.example.com "ls || rm -rf /"`, true, "ls allowed but rm -rf not"},

		// All subcommands allowed should work
		{`ssh server.example.com "ls && cat file"`, false, "both ls and cat allowed"},
		{`ssh server.example.com "ls; cat file"`, false, "semicolon chain with allowed commands"},
		{`ssh server.example.com "ls | cat"`, false, "pipe with allowed commands"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckSSHCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected SSH command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected SSH command %q to be allowed, got: %v", tt.command, err)
			}
		})
	}
}

func TestCheckSSHCommand_CommandChainingDenylist(t *testing.T) {
	// Test command chaining in denylist mode
	cfg := &config.Config{
		SSH: config.SSHConfig{
			AllowedHosts:     []string{"*.example.com"},
			AllowAllCommands: true,
			DeniedCommands:   []string{"rm -rf", "shutdown"},
		},
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		command     string
		shouldBlock bool
		desc        string
	}{
		// Chaining should still catch denied commands
		{`ssh server.example.com "ls && rm -rf /"`, true, "rm -rf in chain blocked"},
		{`ssh server.example.com "cat file; shutdown"`, true, "shutdown in chain blocked"},

		// Chains without denied commands should work
		{`ssh server.example.com "ls && cat && grep foo"`, false, "chain without denied commands"},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckSSHCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected SSH command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected SSH command %q to be allowed, got: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_CommandSubstitutionsAndShellSyntax(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"git push", "npm publish"},
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		desc        string
		command     string
		shouldBlock bool
	}{
		// Command substitutions
		{"command substitution $(...)", "$(git push origin main)", true},
		{"backtick substitution", "`git push origin main`", true},
		{"command substitution inside double quotes", `echo "$(git push origin main)"`, true},
		{"backtick inside double quotes", "echo \"`git push origin main`\"", true},
		{"nested command substitution", "echo $(echo $(git push origin main))", true},
		{"substitution in bare assignment", "x=$(git push origin main)", true},
		{"substitution in command prefix assignment", "x=$(git push origin main) echo ok", true},
		{"substitution in export declaration", "export X=$(git push origin main)", true},
		{"substitution in parameter expansion default", `echo "${FOO:-$(git push origin main)}"`, true},
		{"substitution in test clause", "[[ $(git push origin main) == ok ]]", true},
		{"substitution in unquoted heredoc", "cat <<EOF\n$(git push origin main)\nEOF", true},

		// Process substitutions
		{"process substitution input", "cat <(git push origin main)", true},
		{"process substitution output", "echo hi >(git push origin main)", true},

		// Subshells, groups, multiline, background, pipe stderr
		{"subshell", "(git push origin main)", true},
		{"subshell chain", "(cd repo && git push origin main)", true},
		{"brace group", "{ git push origin main; }", true},
		{"multiline newline separator", "ls\ngit push origin main", true},
		{"background operator", "ls & git push origin main", true},
		{"pipe stderr |&", "echo hi |& git push origin main", true},

		// Leading env assignments and redirections
		{"leading env assignment", "FOO=1 GIT_TERMINAL_PROMPT=0 git push origin main", true},
		{"leading input redirection", "</dev/null git push origin main", true},
		{"leading stderr redirection", "2>/dev/null git push origin main", true},

		// Control flow, negation, time, function bodies
		{"if then", "if true; then git push origin main; fi", true},
		{"for loop", "for x in a; do git push origin main; done", true},
		{"while loop", "while false; do git push origin main; done", true},
		{"case clause", "case x in x) git push origin main;; esac", true},
		{"function declaration", "f() { git push origin main; }; f", true},
		{"negated command", "! git push origin main", true},
		{"time keyword", "time git push origin main", true},

		// Escapes and quote concatenation
		{"leading backslash", `\git push origin main`, true},
		{"inline backslash", `g\it push origin main`, true},
		{"quote concatenation", `'g''it' "pu"sh origin main`, true},
		{"ansi-c hex escape", `$'\x67it' push origin main`, true},

		// False-positive safety (must be allowed)
		{"single-quoted $(...)", `echo '$(git push origin main)'`, false},
		{"single-quoted backticks", "echo '`git push origin main`'", false},
		{"double-quoted plain arg", `echo "git push origin main"`, false},
		{"comment containing denied command", "git status # git push origin main", false},
		{"quoted heredoc with $(...)", "cat <<'EOF'\n$(git push origin main)\nEOF", false},
		{"arithmetic expansion", "echo $((1 + 2))", false},
		{"command -v lookup", "command -v git", false},
		{"command -V lookup", "command -V git", false},
		{"command -pv lookup", "command -pv git", false},
		{"ionice targeting existing pid", "ionice -c 3 -p 1234", false},
		{"sudo list permission check", "sudo -l git push", false},
		{"safe command", "FOO=1 git status", false},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected command %q to be allowed, got error: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_CommandWrappers(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"git push", "npm publish"},
			Allow:       []string{"git push origin docs"},
			UseDefaults: boolPtr(false),
		},
	}

	tests := []struct {
		desc        string
		command     string
		shouldBlock bool
	}{
		// env
		{"env basic", "env git push origin main", true},
		{"env full path", "/usr/bin/env git push origin main", true},
		{"env with flags and assignments", "env -i FOO=1 BAR=2 git push origin main", true},
		{"env with unset and chdir", "env -u HOME --chdir=/tmp git push origin main", true},
		{"env with -- and assignment", "env -- FOO=1 git push origin main", true},
		{"env -S split string", "env -S 'FOO=1 git push origin main'", true},
		{"env --split-string=", "env --split-string='git push origin main'", true},
		{"env bundled -iS", "env -iS 'git push origin main'", true},
		{"env with allowlisted inner command", "env git push origin docs", false},

		// nohup / setsid / command / builtin / exec / time
		{"nohup", "nohup git push origin main", true},
		{"nohup --", "nohup -- git push origin main", true},
		{"setsid -f", "setsid -f git push origin main", true},
		{"command", "command git push origin main", true},
		{"command -p --", "command -p -- git push origin main", true},
		{"builtin eval", `builtin eval "git push origin main"`, true},
		{"exec", "exec git push origin main", true},
		{"exec -a", "exec -a fake git push origin main", true},
		{"external /usr/bin/time", "/usr/bin/time -p git push origin main", true},

		// nice / timeout / stdbuf
		{"nice", "nice git push origin main", true},
		{"nice -n 10", "nice -n 10 git push origin main", true},
		{"nice -n10", "nice -n10 git push origin main", true},
		{"nice --adjustment=", "nice --adjustment=5 git push origin main", true},
		{"nice legacy -10", "nice -10 git push origin main", true},
		{"nice legacy +10", "nice +10 git push origin main", true},
		{"nice legacy --10", "nice --10 git push origin main", true},
		{"timeout", "timeout 10 git push origin main", true},
		{"timeout with flags", "timeout -k 5 -sTERM --foreground 10s git push origin main", true},
		{"timeout --", "timeout -- 10s git push origin main", true},
		{"timeout with allowlisted inner command", "timeout 10 git push origin docs", false},
		{"stdbuf -oL", "stdbuf -oL git push origin main", true},
		{"stdbuf multiple flags", "stdbuf -i0 -o L --error=0 git push origin main", true},

		// ionice / chrt / taskset / sudo / doas / xargs
		{"ionice", "ionice -c 3 git push origin main", true},
		{"chrt", "chrt -f 10 git push origin main", true},
		{"taskset", "taskset -c 0 git push origin main", true},
		{"sudo with flags and env", "sudo -u root -E FOO=1 git push origin main", true},
		{"sudo with -B and -N flags", "sudo -B -N git push origin main", true},
		{"sudo -e edit does not execute command", "sudo -e git push", false},
		{"sudo --edit does not execute command", "sudo --edit git push", false},
		{"doas", "doas -u root git push origin main", true},
		{"xargs basic", "echo main | xargs git push origin", true},
		{"xargs flags", "echo main | xargs -0 -n 1 -I{} git push origin {}", true},
		{"xargs optional -i", "echo main | xargs -i git push origin {}", true},

		// eval and nested shell edge cases
		{"eval string", `eval "git push origin main"`, true},
		{"eval --", `eval -- git push origin main`, true},
		{"bash --rcfile before -c", `bash --rcfile /dev/null -c 'git push origin main'`, true},
		{"bash -c --", `bash -c -- 'git push origin main'`, true},
		{"bash -c -l", `bash -c -l 'git push origin main'`, true},
		{"bash -o pipefail -c", `bash -o pipefail -c 'git push origin main'`, true},
		{"fish --command=", `fish --command='git push origin main'`, true},

		// Deeply chained wrappers
		{"chained wrappers", "env FOO=1 timeout 10 nice -n 5 stdbuf -oL nohup command -p git push origin main", true},
		{"wrappers around nested shells and subst", `env bash -c "nohup timeout 5 sh -c '\$(git push origin main)'"`, true},
		{"safe wrapped command", "env FOO=1 timeout 10 nice -n 5 git status", false},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			err := CheckCommand(tt.command, cfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected command %q to be allowed, got error: %v", tt.command, err)
			}
		})
	}
}

func TestCheckCommand_WrapperItselfDeniedAndDepthCap(t *testing.T) {
	cfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"env"},
			UseDefaults: boolPtr(false),
		},
	}

	if err := CheckCommand("env ls", cfg); err == nil {
		t.Fatal("expected env ls to be blocked when env itself is denied")
	}

	// Excessive wrapper nesting must fail closed when command policy is active,
	// so deep chains cannot hide denied commands beyond the depth cap.
	denyGitPushCfg := &config.Config{
		Command: config.CommandConfig{
			Deny:        []string{"git push"},
			UseDefaults: boolPtr(false),
		},
	}
	deepDenied := strings.Repeat("env ", 30) + "git push origin main"
	if err := CheckCommand(deepDenied, denyGitPushCfg); err == nil {
		t.Fatal("expected deeply nested env chain hiding git push to fail closed")
	}
	deepAllowedName := strings.Repeat("env ", 30) + "git status"
	if err := CheckCommand(deepAllowedName, denyGitPushCfg); err == nil {
		t.Fatal("expected deeply nested env chain exceeding depth cap to fail closed")
	}

	// Deep env -S splitting exceeding maxEnvSplitDepth must also fail closed.
	nestedEnvSplit := "git push origin main"
	for range maxEnvSplitDepth + 2 {
		nestedEnvSplit = "-S '" + strings.ReplaceAll(nestedEnvSplit, "'", `'\''`) + "'"
	}
	if err := CheckCommand("env "+nestedEnvSplit, denyGitPushCfg); err == nil {
		t.Fatal("expected deeply nested env -S chain exceeding split depth to fail closed")
	}

	// A wrapper chain right at maxCommandExpandDepth terminating in a non-wrapper
	// allowed command must still succeed without false-positive truncation.
	exactDepth := strings.Repeat("env ", maxCommandExpandDepth) + "git status"
	if err := CheckCommand(exactDepth, denyGitPushCfg); err != nil {
		t.Fatalf("expected wrapper chain at exact depth cap to succeed, got: %v", err)
	}

	// When no command policy is active at all, deep wrapper chains terminate cleanly.
	noPolicyCfg := &config.Config{
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}
	if err := CheckCommand(deepAllowedName, noPolicyCfg); err != nil {
		t.Fatalf("expected deep wrapper chain with no active policy to succeed, got: %v", err)
	}
}

func TestCheckSSHCommand_SubstitutionsWrappersAndFailClosed(t *testing.T) {
	allowlistCfg := &config.Config{
		SSH: config.SSHConfig{
			AllowedHosts:    []string{"*.example.com"},
			AllowedCommands: []string{"ls", "cat"},
		},
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}

	allowlistTests := []struct {
		desc        string
		command     string
		shouldBlock bool
	}{
		{"remote command substitution $(...)", `ssh server.example.com "ls \$(rm -rf /)"`, true},
		{"remote command substitution literal", `ssh server.example.com 'ls $(rm -rf /)'`, true},
		{"remote backtick substitution", "ssh server.example.com 'ls `rm -rf /`'", true},
		{"remote newline injection", "ssh server.example.com 'ls\nrm -rf /'", true},
		{"remote subshell", `ssh server.example.com '(ls && rm -rf /)'`, true},
		{"remote leading env assignment", `ssh server.example.com 'PATH=/tmp ls'`, true},
		{"remote export declaration", `ssh server.example.com 'export FOO=1'`, true},
		{"remote if clause", `ssh server.example.com 'if true; then ls; fi'`, true},
		{"remote for loop", `ssh server.example.com 'for x in a; do ls; done'`, true},
		{"remote while loop", `ssh server.example.com 'while false; do ls; done'`, true},
		{"remote brace block", `ssh server.example.com '{ ls; }'`, true},
		{"remote single-command subshell", `ssh server.example.com '(ls)'`, true},
		{"remote function declaration", `ssh server.example.com 'f() { ls; }; f'`, true},
		{"remote background job", `ssh server.example.com 'ls &'`, true},
		{"remote unparseable syntax fails closed", `ssh server.example.com 'ls && ('`, true},
		{"remote wrapped command", `ssh server.example.com 'env ls'`, true},
		{"wrapped ssh to denied host", `env ssh other.domain.com ls`, true},
		{"substituted ssh to denied host", `$(ssh other.domain.com ls)`, true},
		{"sshpass wrapped ssh to denied host", `sshpass -p pw ssh other.domain.com ls`, true},
		{"allowed remote chain", `ssh server.example.com 'ls -la && cat /etc/hosts'`, false},
	}

	for _, tt := range allowlistTests {
		t.Run("allowlist/"+tt.desc, func(t *testing.T) {
			err := CheckSSHCommand(tt.command, allowlistCfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected SSH command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected SSH command %q to be allowed, got: %v", tt.command, err)
			}
		})
	}

	// Verify nested parse metadata (ParseError, HasNonSimple) propagates through
	// allowed launchers like sh in SSH allowlist mode.
	allowlistWithShCfg := &config.Config{
		SSH: config.SSHConfig{
			AllowedHosts:    []string{"*.example.com"},
			AllowedCommands: []string{"sh", "ls"},
		},
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}
	nestedShTests := []struct {
		desc        string
		command     string
		shouldBlock bool
	}{
		{"nested non-simple export", `ssh server.example.com "sh -c 'export FOO=1'"`, true},
		{"nested compound if clause", `ssh server.example.com "sh -c 'if true; then ls; fi'"`, true},
		{"nested unparseable script", `ssh server.example.com "sh -c 'ls && ('"`, true},
		{"nested allowed simple command", `ssh server.example.com "sh -c 'ls'"`, false},
	}
	for _, tt := range nestedShTests {
		t.Run("allowlist-nested-sh/"+tt.desc, func(t *testing.T) {
			err := CheckSSHCommand(tt.command, allowlistWithShCfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected SSH command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected SSH command %q to be allowed, got: %v", tt.command, err)
			}
		})
	}

	denylistCfg := &config.Config{
		SSH: config.SSHConfig{
			AllowedHosts:     []string{"*.example.com"},
			AllowAllCommands: true,
			DeniedCommands:   []string{"rm -rf"},
		},
		Command: config.CommandConfig{
			UseDefaults: boolPtr(false),
		},
	}

	denylistTests := []struct {
		desc        string
		command     string
		shouldBlock bool
	}{
		{"remote env wrapper", `ssh server.example.com 'env rm -rf /'`, true},
		{"remote substitution", `ssh server.example.com '$(rm -rf /)'`, true},
		{"remote newline chain", "ssh server.example.com 'ls\nrm -rf /'", true},
		{"remote excessive wrapper depth fails closed", `ssh server.example.com '` + strings.Repeat("env ", 30) + `rm -rf /'`, true},
		{"safe remote command", `ssh server.example.com 'ls -la'`, false},
	}

	for _, tt := range denylistTests {
		t.Run("denylist/"+tt.desc, func(t *testing.T) {
			err := CheckSSHCommand(tt.command, denylistCfg)
			if tt.shouldBlock && err == nil {
				t.Errorf("expected SSH command %q to be blocked", tt.command)
			}
			if !tt.shouldBlock && err != nil {
				t.Errorf("expected SSH command %q to be allowed, got: %v", tt.command, err)
			}
		})
	}
}
