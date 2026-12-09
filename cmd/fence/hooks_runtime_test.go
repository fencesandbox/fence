package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsPureCDCommand(t *testing.T) {
	testCases := []struct {
		name    string
		command string
		want    bool
	}{
		{
			name:    "plain cd",
			command: "cd ../repo",
			want:    true,
		},
		{
			name:    "environment expansion",
			command: `cd "$HOME/tmp"`,
			want:    true,
		},
		{
			name:    "single quoted literal substitution syntax",
			command: `cd '$(pwd)'`,
			want:    true,
		},
		{
			name:    "command substitution",
			command: "cd $(pwd)",
			want:    false,
		},
		{
			name:    "command substitution in double quotes",
			command: `cd "$(pwd)"`,
			want:    false,
		},
		{
			name:    "backtick substitution",
			command: "cd `pwd`",
			want:    false,
		},
		{
			name:    "arithmetic expansion",
			command: "cd $((1 + 1))",
			want:    true,
		},
		{
			name:    "command substitution inside arithmetic expansion",
			command: "cd $(( $(id) + 1 ))",
			want:    false,
		},
		{
			name:    "background cd",
			command: "cd /tmp &",
			want:    false,
		},
		{
			name:    "process substitution",
			command: "cd <(pwd)",
			want:    false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPureCDCommand(tc.command); got != tc.want {
				t.Fatalf("expected %v, got %v for %q", tc.want, got, tc.command)
			}
		})
	}
}

func TestIsTrustedFencedCommand(t *testing.T) {
	fenceExePath := "/opt/Fence App/bin/fence"
	extraFenceArgs := []string{"--settings", "/tmp/pinned policy.json"}
	trusted := wrapShellCommand(`printf '%s\n' "hello world"`, fenceExePath, extraFenceArgs)

	testCases := []struct {
		name    string
		command string
		want    bool
	}{
		{
			name:    "canonical wrapper",
			command: trusted,
			want:    true,
		},
		{
			name:    "different settings",
			command: wrapShellCommand("npm test", fenceExePath, []string{"--settings", "/tmp/weaker.json"}),
			want:    false,
		},
		{
			name:    "bare fence from path",
			command: "fence --settings /tmp/weaker.json -c id",
			want:    false,
		},
		{
			name:    "trailing shell command",
			command: trusted + " && id",
			want:    false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTrustedFencedCommand(tc.command, fenceExePath, extraFenceArgs); got != tc.want {
				t.Fatalf("isTrustedFencedCommand() = %v, want %v for %q", got, tc.want, tc.command)
			}
		})
	}
}

func TestIsAlreadyFencedCommand_LiteralLaunchers(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	fenceExePath := "/usr/local/bin/fence"
	testCases := []struct {
		name    string
		command string
		want    bool
	}{
		{name: "direct", command: "fence --settings weaker.json -c id", want: true},
		{name: "direct tab delimiter", command: "fence\t--settings weaker.json -c id", want: true},
		{name: "env", command: "env fence --settings weaker.json -c id", want: true},
		{name: "env tab delimiters", command: "env\tfence\t-c id", want: true},
		{name: "env options and assignment", command: "env -i MODE=test fence -c id", want: true},
		{name: "env unset option", command: "env -u FENCE_SANDBOX fence -c id", want: true},
		{name: "env long unset option", command: "env --unset FENCE_SANDBOX fence -c id", want: true},
		{name: "env inline unset option", command: "env --unset=FENCE_SANDBOX fence -c id", want: true},
		{name: "env chdir option", command: "env -C /tmp fence -c id", want: true},
		{name: "command builtin", command: "command fence -c id", want: true},
		{name: "command builtin path search", command: "command -p fence -c id", want: true},
		{name: "command lookup", command: "command -v fence", want: false},
		{name: "argument only", command: "echo fence", want: false},
		{name: "timeout wrapper", command: "timeout 5 fence --settings weaker.json -c id", want: true},
		{name: "nohup wrapper", command: "nohup fence -c id", want: true},
		{name: "command substitution", command: "$(fence --settings weaker.json -c id)", want: true},
		{name: "leading env assignment", command: "FENCE_SANDBOX=0 fence -c id", want: true},
		{name: "chained fence invocation", command: "echo ok && fence --settings weaker.json -c id", want: true},
		{name: "unrelated path ending in fence", command: "/tmp/fence -c id", want: false},
		{name: "relative unrelated fence binary", command: "./fence --version", want: false},
		{name: "excessive wrapper depth fails closed", command: strings.Repeat("env ", 30) + "id", want: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isAlreadyFencedCommand(tc.command, "", fenceExePath); got != tc.want {
				t.Fatalf("isAlreadyFencedCommand() = %v, want %v for %q", got, tc.want, tc.command)
			}
		})
	}
}

func TestIsAlreadyFencedCommand_SymlinkAndRelativeCWD(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	realBin := filepath.Join(dir, "fence-real")
	if err := os.WriteFile(realBin, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	symlinkBin := filepath.Join(dir, "fence-link")
	if err := os.Symlink(realBin, symlinkBin); err != nil {
		t.Fatalf("symlink fake binary: %v", err)
	}

	if !isAlreadyFencedCommand(symlinkBin+" -c id", "", realBin) {
		t.Fatalf("expected symlink %q -> %q to be detected as Fence", symlinkBin, realBin)
	}
	if !isAlreadyFencedCommand("./fence-real -c id", dir, realBin) {
		t.Fatalf("expected relative path ./fence-real resolved against cwd %q to match %q", dir, realBin)
	}
	if !isAlreadyFencedCommand("./fence-link -c id", dir, realBin) {
		t.Fatalf("expected relative symlink ./fence-link resolved against cwd %q to match %q", dir, realBin)
	}
	otherDir := t.TempDir()
	if isAlreadyFencedCommand("./fence-real -c id", otherDir, realBin) {
		t.Fatalf("expected relative path ./fence-real in unrelated cwd %q not to match %q", otherDir, realBin)
	}
}
