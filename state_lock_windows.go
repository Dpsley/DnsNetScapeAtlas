//go:build windows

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
	pathPointer, err := syscall.UTF16PtrFromString(lockPath)
	if err != nil {
		return nil, err
	}
	handle, err := syscall.CreateFile(
		pathPointer,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ,
		nil,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		if isAgentStateLockContention(err) {
			return nil, stateLockInUseError(operation, configPath, statePath, lockPath, err)
		}
		return nil, fmt.Errorf("lock agent state %q: %w", statePath, err)
	}
	file := os.NewFile(uintptr(handle), lockPath)
	if err := writeAgentStateLockOwner(file, newAgentStateLockOwner(operation, configPath, statePath)); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("write agent state lock owner metadata: %w", err)
	}
	return &agentStateLock{file: file}, nil
}

func isAgentStateLockContention(err error) bool {
	// CreateFile reports an already-open writer as one of these Win32 codes.
	// Keep other errors (ACL, disk, path, or I/O failures) restartable.
	return errors.Is(err, syscall.Errno(32)) || // ERROR_SHARING_VIOLATION
		errors.Is(err, syscall.Errno(33)) // ERROR_LOCK_VIOLATION
}

// agentStateLockIsHeld probes the operating-system sharing lock without
// trusting or changing the diagnostic JSON stored in the lock file.
func agentStateLockIsHeld(lockPath string) (bool, error) {
	pathPointer, err := syscall.UTF16PtrFromString(lockPath)
	if err != nil {
		return false, err
	}
	handle, err := syscall.CreateFile(
		pathPointer,
		syscall.GENERIC_WRITE,
		syscall.FILE_SHARE_READ,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		if isAgentStateLockContention(err) {
			return true, nil
		}
		return false, fmt.Errorf("probe agent state lock %q: %w", lockPath, err)
	}
	return false, syscall.CloseHandle(handle)
}

func (lock *agentStateLock) Close() error {
	if lock == nil || lock.file == nil {
		return nil
	}
	return lock.file.Close()
}
