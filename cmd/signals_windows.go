// Copyright 2026 Aleksandr Mikheenko
// SPDX-License-Identifier: MIT

//go:build windows

package main

import (
	"os"
	"syscall"
)

func ignoreBrokenPipe() {}

func terminationSignals() []os.Signal {
	return []os.Signal{os.Interrupt, syscall.SIGTERM}
}
