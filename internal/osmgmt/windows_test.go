// Copyright 2026 Aleksandr Mikheenko
// SPDX-License-Identifier: MIT

package osmgmt

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestWindowsNoPowerShellExecution(t *testing.T) {
	forbidden := []string{
		"powershell",
		"EncodedCommand",
		"os/exec",
		"exec.Command",
		"New-LocalUser",
		"Set-LocalUser",
		"Get-CimInstance",
	}
	for _, filename := range []string{"windows.go", "windows_logic.go"} {
		raw, err := os.ReadFile(filename)
		if err != nil {
			t.Fatalf("read %s: %v", filename, err)
		}
		lower := strings.ToLower(string(raw))
		for _, token := range forbidden {
			if strings.Contains(lower, strings.ToLower(token)) {
				t.Fatalf("%s contains forbidden PowerShell/process token %q", filename, token)
			}
		}
	}
	if _, err := os.Stat("windows_script.go"); !os.IsNotExist(err) {
		t.Fatalf("windows_script.go should be retired, got stat err=%v", err)
	}
}

func TestValidateWindowsSerialRejectsPlaceholders(t *testing.T) {
	for _, bad := range []string{
		"",
		"   ",
		"Unknown",
		"unknown",
		"To be filled by O.E.M.",
		"TO BE FILLED BY O.E.M.",
		"Default string",
		"0",
		"00000000-0000-0000-0000-000000000000",
		"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
		"System Serial Number",
		"Chassis Serial Number",
		"Board Serial Number",
		"Not Specified",
		"not specified",
		"None",
		"N/A",
		"bad\x00serial",
		"bad\nserial",
	} {
		if got, err := validateWindowsSerial(bad); err == nil {
			t.Fatalf("validateWindowsSerial(%q) = %q, want an error", bad, got)
		}
	}
	for _, good := range []string{"PF2ABCDE", " 5CD1234XYZ ", "VMware-56 4d 12 ab", "7967FCD2-0CE4-4C0E-AE6C-F66536181D11"} {
		got, err := validateWindowsSerial(good)
		if err != nil {
			t.Fatalf("validateWindowsSerial(%q): %v", good, err)
		}
		if got != strings.TrimSpace(good) {
			t.Fatalf("validateWindowsSerial(%q) = %q, want the trimmed value", good, got)
		}
	}
}

func TestVersionConstantExists(t *testing.T) {
	re := regexp.MustCompile(`const Version = "([^"]+)"`)
	data, err := os.ReadFile(filepath.Join("..", "version", "version.go"))
	if err != nil {
		t.Fatalf("read version.go: %v", err)
	}
	if !re.Match(data) {
		t.Fatalf("internal/version/version.go carries no Version constant")
	}
}

func TestPickWindowsSerialFallsBackPastAPlaceholder(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		want    string
		wantErr string
	}{
		{"BIOS value wins", "BIOS=TESTSER0001\r\nCSP=TESTSER0002\r\n", "TESTSER0001", ""},
		{"blank BIOS value", "BIOS=\r\nCSP=TESTSER0002\r\n", "TESTSER0002", ""},
		{"placeholder BIOS value", "BIOS=Default string\r\nCSP=TESTSER0002\r\n", "TESTSER0002", ""},
		{"O.E.M. placeholder BIOS value", "BIOS=To be filled by O.E.M.\nCSP=TESTSER0002", "TESTSER0002", ""},
		{"UUID fallback when BIOS and CSP are placeholders", "BIOS=Default string\r\nCSP=To be filled by O.E.M.\r\nUUID=7967FCD2-0CE4-4C0E-AE6C-F66536181D11\r\n", "7967FCD2-0CE4-4C0E-AE6C-F66536181D11", ""},
		{"all three are placeholders", "BIOS=Default string\r\nCSP=To be filled by O.E.M.\r\nUUID=FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF\r\n", "", `placeholder serial "Default string"`},
		{"both are placeholders", "BIOS=Default string\r\nCSP=To be filled by O.E.M.\r\n", "", `placeholder serial "Default string"`},
		{"both are blank", "BIOS=\r\nCSP=\r\n", "", "no serial"},
		{"CLIXML noise before the tagged lines", "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"><Obj S=\"progress\"/></Objs>\r\nBIOS=TESTSER0001\r\nCSP=TESTSER0002\r\n", "TESTSER0001", ""},
		{"noise only", "#< CLIXML\r\n<Objs Version=\"1.1.0.1\"></Objs>\r\n", "", "tagged"},
		{"empty output", "", "", "tagged"},
		{"untagged serial is ignored", "TESTSER0001\r\n", "", "tagged"},
		{"valid BIOS and a different valid CSP", "BIOS=TESTSER0001\nCSP=TESTSER0099\n", "TESTSER0001", ""},
		{"spaces around the tagged line", "  BIOS=TESTSER0001  \r\n", "TESTSER0001", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := pickWindowsSerial(tc.raw)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("pickWindowsSerial(%q) = %q, %v, want an error with %q", tc.raw, got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("pickWindowsSerial(%q) = %q, %v, want %q", tc.raw, got, err, tc.want)
			}
		})
	}
}
