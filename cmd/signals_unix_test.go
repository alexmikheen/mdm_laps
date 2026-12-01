// Copyright 2026 Aleksandr Mikheenko
// SPDX-License-Identifier: MIT

//go:build !windows

package main

import (
	"context"
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"golaps/internal/osmgmt"
)

func TestWithSignalCausePropagatesErrTerminated(t *testing.T) {
	ctx, stop := withSignalCause(context.Background(), syscall.SIGUSR1)
	defer stop()

	if err := syscall.Kill(os.Getpid(), syscall.SIGUSR1); err != nil {
		t.Fatalf("could not send SIGUSR1: %v", err)
	}

	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("withSignalCause did not cancel after SIGUSR1")
	}

	if !errors.Is(context.Cause(ctx), osmgmt.ErrTerminated) {
		t.Fatalf("context.Cause(ctx) = %v, want osmgmt.ErrTerminated", context.Cause(ctx))
	}
}
