// Copyright 2026 Aleksandr Mikheenko
// SPDX-License-Identifier: MIT

package config

import (
	"bytes"
	"context"
	"log"
	"strings"
	"testing"
)

func baseTestSources(env map[string]string) sources {
	return sources{
		args:   []string{"golaps"},
		stdin:  strings.NewReader(""),
		getenv: func(k string) string { return env[k] },
		preference: func(context.Context, string) (string, bool) {
			return "", false
		},
		keychainToken: func(context.Context) (string, error) {
			return "", nil
		},
	}
}

func TestLoadFromEnv(t *testing.T) {
	src := baseTestSources(map[string]string{
		"LAPS_ADMIN_USER":      "localadmin",
		"LAPS_VAULT_ID":        "vault-123",
		"LAPS_VAULT_TYPE":      "onepassword",
		"LAPS_VAULT_TOKEN":     "  tok_abc  ",
		"LEGACY_ADMIN_PASS":    "  legacy123  ",
		"LAPS_PASSWORD_LENGTH": "22",
	})
	cfg, err := load(context.Background(), src)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if cfg.AdminUser != "localadmin" {
		t.Errorf("AdminUser = %q, want localadmin", cfg.AdminUser)
	}
	if cfg.VaultToken != "tok_abc" {
		t.Errorf("VaultToken = %q, want tok_abc", cfg.VaultToken)
	}
	if cfg.LegacyAdminPass != "legacy123" {
		t.Errorf("LegacyAdminPass = %q, want legacy123", cfg.LegacyAdminPass)
	}
	if cfg.PassLength != 22 {
		t.Errorf("PassLength = %d, want 22", cfg.PassLength)
	}
	if cfg.ProbeURL != defaultOnePasswordProbeURL {
		t.Errorf("ProbeURL = %q, want %q", cfg.ProbeURL, defaultOnePasswordProbeURL)
	}
}

func TestLoadSecretsFromStdin(t *testing.T) {
	src := baseTestSources(map[string]string{
		"LAPS_ADMIN_USER": "localadmin",
		"LAPS_VAULT_ID":   "vault-123",
		"LAPS_VAULT_TYPE": "onepassword",
	})
	src.args = []string{"golaps", "--secrets-from-stdin"}
	src.stdin = strings.NewReader("\uFEFF  stdin_token \r\n  stdin_legacy \r\n")

	cfg, err := load(context.Background(), src)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if cfg.VaultToken != "stdin_token" {
		t.Errorf("VaultToken = %q, want stdin_token", cfg.VaultToken)
	}
	if cfg.LegacyAdminPass != "stdin_legacy" {
		t.Errorf("LegacyAdminPass = %q, want stdin_legacy", cfg.LegacyAdminPass)
	}
}

func TestValidateAdminUserRejectsReservedAndInvalid(t *testing.T) {
	badUnix := []string{"root", "laps-bridge", "daemon", "nobody", "_spotlight", "BadUpper", "bad space", ""}
	for _, name := range badUnix {
		if err := validateAdminUserForOS(name, "darwin"); err == nil {
			t.Errorf("validateAdminUserForOS(%q, darwin) succeeded, want error", name)
		}
	}
	goodUnix := []string{"localadmin", "it_admin", "laps-admin01"}
	for _, name := range goodUnix {
		if err := validateAdminUserForOS(name, "darwin"); err != nil {
			t.Errorf("validateAdminUserForOS(%q, darwin) failed: %v", name, err)
		}
	}

	badWin := []string{"Administrator", "Guest", "WDAGUtilityAccount", "laps-bridge", "bad space", "TooLongWindowsAccountName", ""}
	for _, name := range badWin {
		if err := validateAdminUserForOS(name, "windows"); err == nil {
			t.Errorf("validateAdminUserForOS(%q, windows) succeeded, want error", name)
		}
	}
	goodWin := []string{"LocalAdmin", "LAPSAdmin", "it.admin-01"}
	for _, name := range goodWin {
		if err := validateAdminUserForOS(name, "windows"); err != nil {
			t.Errorf("validateAdminUserForOS(%q, windows) failed: %v", name, err)
		}
	}
}

func TestClampPassLength(t *testing.T) {
	if got := clampPassLength(8); got != minPassLength {
		t.Errorf("clampPassLength(8) = %d, want %d", got, minPassLength)
	}
	if got := clampPassLength(128); got != maxPassLength {
		t.Errorf("clampPassLength(128) = %d, want %d", got, maxPassLength)
	}
	if got := clampPassLength(24); got != 24 {
		t.Errorf("clampPassLength(24) = %d, want 24", got)
	}
}

func TestLoadBoolOptionsDefaultsAndEnv(t *testing.T) {
	src := baseTestSources(map[string]string{
		"LAPS_ADMIN_USER":  "localadmin",
		"LAPS_VAULT_ID":    "vault-123",
		"LAPS_VAULT_TYPE":  "onepassword",
		"LAPS_VAULT_TOKEN": "tok_abc",
	})
	cfg, err := load(context.Background(), src)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if cfg.AvoidAmbiguous || cfg.HideFromSignIn || cfg.AllowExistingTakeover {
		t.Fatalf("expected bool options to default false, got %+v", cfg)
	}

	srcEnv := baseTestSources(map[string]string{
		"LAPS_ADMIN_USER":              "localadmin",
		"LAPS_VAULT_ID":                "vault-123",
		"LAPS_VAULT_TYPE":              "onepassword",
		"LAPS_VAULT_TOKEN":             "tok_abc",
		"LAPS_AVOID_AMBIGUOUS":         "true",
		"LAPS_HIDE_FROM_SIGNIN":        "1",
		"LAPS_ALLOW_EXISTING_TAKEOVER": "TRUE",
	})
	cfg, err = load(context.Background(), srcEnv)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if !cfg.AvoidAmbiguous || !cfg.HideFromSignIn || !cfg.AllowExistingTakeover {
		t.Fatalf("expected all bool options true, got AvoidAmbiguous=%v HideFromSignIn=%v AllowExistingTakeover=%v",
			cfg.AvoidAmbiguous, cfg.HideFromSignIn, cfg.AllowExistingTakeover)
	}
}

func TestLoadBoolOptionsManagedPreferenceAndPrecedence(t *testing.T) {
	src := baseTestSources(map[string]string{
		"LAPS_ADMIN_USER":       "localadmin",
		"LAPS_VAULT_ID":         "vault-123",
		"LAPS_VAULT_TYPE":       "onepassword",
		"LAPS_VAULT_TOKEN":      "tok_abc",
		"LAPS_AVOID_AMBIGUOUS":  "false",
		"LAPS_HIDE_FROM_SIGNIN": "not-a-bool",
	})
	src.preference = func(_ context.Context, key string) (string, bool) {
		switch key {
		case "AvoidAmbiguous":
			return "1", true
		case "HideFromSignIn":
			return "1", true
		case "AllowExistingTakeover":
			return "true", true
		default:
			return "", false
		}
	}
	cfg, err := load(context.Background(), src)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if cfg.AvoidAmbiguous {
		t.Errorf("AvoidAmbiguous = true, want false (env should override managed preference)")
	}
	if !cfg.HideFromSignIn {
		t.Errorf("HideFromSignIn = false, want true (invalid env should fall back to managed preference)")
	}
	if !cfg.AllowExistingTakeover {
		t.Errorf("AllowExistingTakeover = false, want true (from managed preference)")
	}
}

func TestLoadBoolOptionsLogsWarningOnInvalidValue(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	src := baseTestSources(map[string]string{
		"LAPS_ADMIN_USER":       "localadmin",
		"LAPS_VAULT_ID":         "vault-123",
		"LAPS_VAULT_TYPE":       "onepassword",
		"LAPS_VAULT_TOKEN":      "tok_abc",
		"LAPS_HIDE_FROM_SIGNIN": "yes",
	})
	src.preference = func(_ context.Context, key string) (string, bool) {
		if key == "AvoidAmbiguous" {
			return "truu", true
		}
		return "", false
	}

	cfg, err := load(context.Background(), src)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if cfg.HideFromSignIn || cfg.AvoidAmbiguous {
		t.Fatalf("invalid bool values should default false, got HideFromSignIn=%v AvoidAmbiguous=%v", cfg.HideFromSignIn, cfg.AvoidAmbiguous)
	}
	logged := buf.String()
	if !strings.Contains(logged, `[WARNING] Invalid boolean value "yes" for LAPS_HIDE_FROM_SIGNIN`) {
		t.Errorf("missing env warning in log: %s", logged)
	}
	if !strings.Contains(logged, `[WARNING] Invalid boolean value "truu" for managed preference AvoidAmbiguous`) {
		t.Errorf("missing preference warning in log: %s", logged)
	}
}
