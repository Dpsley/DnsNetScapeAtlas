//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

type agentStateLock struct {
	file *os.File
}

func acquireAgentStateLock(statePath string) (*agentStateLock, error) {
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
		0,
		nil,
		syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("agent state is already in use; use collect --no-state for a read-only one-shot audit: %w", err)
	}
	return &agentStateLock{file: os.NewFile(uintptr(handle), lockPath)}, nil
}

func (lock *agentStateLock) Close() error {
	if lock == nil || lock.file == nil {
		return nil
	}
	return lock.file.Close()
}
