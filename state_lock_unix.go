//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

type agentStateLock struct {
	file *os.File
}

func acquireAgentStateLock(statePath, operation, configPath string) (*agentStateLock, error) {
	lockPath := statePath + ".lock"
	if directory := filepath.Dir(lockPath); directory != "." {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return nil, err
		}
	}
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = file.Close()
		if isAgentStateLockContention(err) {
			return nil, stateLockInUseError(operation, configPath, statePath, lockPath, err)
		}
		return nil, fmt.Errorf("lock agent state %q: %w", statePath, err)
	}
	if err := writeAgentStateLockOwner(file, newAgentStateLockOwner(operation, configPath, statePath)); err != nil {
		_ = syscall.Flock(int(file.Fd()), syscall.LOCK_UN)
		_ = file.Close()
		return nil, fmt.Errorf("write agent state lock owner metadata: %w", err)
	}
	return &agentStateLock{file: file}, nil
}

func isAgentStateLockContention(err error) bool {
	return errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN)
}

// agentStateLockIsHeld probes the operating-system lock without trusting or
// changing the diagnostic JSON stored in the lock file.
func agentStateLockIsHeld(lockPath string) (bool, error) {
	file, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		return false, err
	}
	defer file.Close()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if isAgentStateLockContention(err) {
			return true, nil
		}
		return false, fmt.Errorf("probe agent state lock %q: %w", lockPath, err)
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_UN); err != nil {
		return false, fmt.Errorf("release agent state lock probe %q: %w", lockPath, err)
	}
	return false, nil
}

func (lock *agentStateLock) Close() error {
	if lock == nil || lock.file == nil {
		return nil
	}
	unlockErr := syscall.Flock(int(lock.file.Fd()), syscall.LOCK_UN)
	closeErr := lock.file.Close()
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
