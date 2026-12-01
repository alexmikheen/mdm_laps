// Copyright 2026 Aleksandr Mikheenko
// SPDX-License-Identifier: MIT

//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func ignoreBrokenPipe() {
	signal.Ignore(syscall.SIGPIPE)
}

func terminationSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}
