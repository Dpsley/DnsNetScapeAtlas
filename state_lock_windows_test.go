//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestAgentStateLockContentionClassificationWindows(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "sharing violation", err: syscall.Errno(32), want: true},
		{name: "wrapped lock violation", err: fmt.Errorf("wrapped: %w", syscall.Errno(33)), want: true},
		{name: "access denied", err: syscall.Errno(5), want: false},
		{name: "disk full", err: syscall.Errno(112), want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isAgentStateLockContention(test.err); got != test.want {
				t.Fatalf("isAgentStateLockContention(%v) = %v, want %v", test.err, got, test.want)
			}
		})
	}
}

func TestAgentStateLockHeldProbeWindows(t *testing.T) {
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
