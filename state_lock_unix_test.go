//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestAgentStateLockContentionClassificationUnix(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "would block", err: syscall.EWOULDBLOCK, want: true},
		{name: "wrapped retry", err: fmt.Errorf("wrapped: %w", syscall.EAGAIN), want: true},
		{name: "permission denied", err: syscall.EACCES, want: false},
		{name: "no locks available", err: syscall.ENOLCK, want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isAgentStateLockContention(test.err); got != test.want {
				t.Fatalf("isAgentStateLockContention(%v) = %v, want %v", test.err, got, test.want)
			}
		})
	}
}

func TestAgentStateLockHeldProbeUnix(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "atlas-state.json")
	lock, err := acquireAgentStateLock(statePath, "run", "atlas-agent.json")
	if err != nil {
		t.Fatal(err)
	}
	held, err := agentStateLockIsHeld(statePath + ".lock")
	if err != nil || !held {
		_ = lock.Close()
		t.Fatalf("held probe = %v, %v; want true, nil", held, err)
	}
	if err := lock.Close(); err != nil {
		t.Fatal(err)
	}
	held, err = agentStateLockIsHeld(statePath + ".lock")
	if err != nil || held {
		t.Fatalf("released probe = %v, %v; want false, nil", held, err)
	}
	if _, err := os.Stat(statePath + ".lock"); err != nil {
		t.Fatalf("probe removed diagnostic lock file: %v", err)
	}
}
