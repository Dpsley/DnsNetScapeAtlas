package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	agentStateLockOwnerSchema  = 1
	maxStateLockOwnerJSONBytes = 64 << 10
)

// agentStateLockOwner is diagnostic metadata only. The operating-system lock,
// not this JSON record or the PID inside it, is authoritative.
type agentStateLockOwner struct {
	SchemaVersion int       `json:"schema_version"`
	PID           int       `json:"pid"`
	Operation     string    `json:"operation"`
	Version       string    `json:"version"`
	StartedAt     time.Time `json:"started_at"`
	HostName      string    `json:"host_name,omitempty"`
	ConfigPath    string    `json:"config_path,omitempty"`
	StatePath     string    `json:"state_path"`
	InvocationID  string    `json:"systemd_invocation_id,omitempty"`
}

type agentStateInUseError struct {
	Operation  string
	ConfigPath string
	StatePath  string
	LockPath   string
	Owner      *agentStateLockOwner
	Cause      error
}

func (err *agentStateInUseError) Error() string {
	owner := "another live Atlas writer"
	if err.Owner != nil {
		parts := []string{}
		if err.Owner.Operation != "" {
			parts = append(parts, "atlas "+err.Owner.Operation)
		}
		if err.Owner.PID > 0 {
			parts = append(parts, fmt.Sprintf("pid %d", err.Owner.PID))
		}
		if err.Owner.HostName != "" {
			parts = append(parts, "host "+err.Owner.HostName)
		}
		if err.Owner.Version != "" {
			parts = append(parts, "version "+err.Owner.Version)
		}
		if !err.Owner.StartedAt.IsZero() {
			parts = append(parts, "since "+err.Owner.StartedAt.UTC().Format(time.RFC3339))
		}
		if len(parts) > 0 {
			owner = strings.Join(parts, ", ")
		}
	}

	message := fmt.Sprintf("agent state %q is already in use by %s", err.StatePath, owner)
	switch err.Operation {
	case "collect":
		command := "atlas collect --no-state -print"
		if err.ConfigPath != "" {
			command = fmt.Sprintf("atlas collect -config %q --no-state -print", err.ConfigPath)
		}
		message += "; for a concurrent read-only audit use " + command +
			"; a stateful collect requires stopping the owning service first"
	case "run":
		message += "; do not start a second writer; use " +
			"\"systemctl status dnsnetscapeatlas.service\" or " +
			"\"systemctl restart dnsnetscapeatlas.service\""
	default:
		message += "; do not remove the lock file while its owner is running"
	}
	if err.Cause != nil {
		message += ": " + err.Cause.Error()
	}
	return message
}

func (err *agentStateInUseError) Unwrap() error {
	return err.Cause
}

func newAgentStateLockOwner(operation, configPath, statePath string) agentStateLockOwner {
	hostName, _ := os.Hostname()
	return agentStateLockOwner{
		SchemaVersion: agentStateLockOwnerSchema,
		PID:           os.Getpid(),
		Operation:     operation,
		Version:       version,
		StartedAt:     time.Now().UTC(),
		HostName:      hostName,
		ConfigPath:    cleanDiagnosticPath(configPath),
		StatePath:     cleanDiagnosticPath(statePath),
		InvocationID:  strings.TrimSpace(os.Getenv("INVOCATION_ID")),
	}
}

func cleanDiagnosticPath(path string) string {
	if path == "" {
		return ""
	}
	cleaned, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	return cleaned
}

func writeAgentStateLockOwner(file *os.File, owner agentStateLockOwner) error {
	payload, err := json.Marshal(owner)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	if err := file.Truncate(0); err != nil {
		return err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if _, err := file.Write(payload); err != nil {
		return err
	}
	return file.Sync()
}

func readAgentStateLockOwner(path string) *agentStateLockOwner {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer file.Close()
	payload, err := io.ReadAll(io.LimitReader(file, maxStateLockOwnerJSONBytes+1))
	if err != nil || len(payload) > maxStateLockOwnerJSONBytes {
		return nil
	}
	var owner agentStateLockOwner
	if err := json.Unmarshal(payload, &owner); err != nil ||
		owner.SchemaVersion != agentStateLockOwnerSchema || owner.PID <= 0 {
		return nil
	}
	return &owner
}

func stateLockInUseError(operation, configPath, statePath, lockPath string, cause error) error {
	return &agentStateInUseError{
		Operation:  operation,
		ConfigPath: cleanDiagnosticPath(configPath),
		StatePath:  cleanDiagnosticPath(statePath),
		LockPath:   cleanDiagnosticPath(lockPath),
		Owner:      readAgentStateLockOwner(lockPath),
		Cause:      cause,
	}
}

func isAgentStateInUse(err error) bool {
	var target *agentStateInUseError
	return errors.As(err, &target)
}
