// Copyright 2026 Aleksandr Mikheenko
// SPDX-License-Identifier: MIT

package osmgmt

import (
	"context"
	"encoding/binary"
	"errors"
	"strings"
	"syscall"
	"testing"
)

type fakeWinAPI struct {
	lookupUserFn              func(username string) (*winUser, error)
	createUserFn              func(username, password, comment string, flags uint32) error
	setUserPasswordFn         func(username, password string) error
	setUserCommentFn          func(username, comment string) error
	setUserFlagsFn            func(username string, flags uint32) error
	addUserToAdministratorsFn func(username string) error
	logonUserFn               func(username, password string) (bool, error)
	hideFromSignInScreenFn    func(username string) error
	readSerialCandidatesFn    func() (string, string, string, error)

	calls []string
}

func (f *fakeWinAPI) record(call string) {
	f.calls = append(f.calls, call)
}

func (f *fakeWinAPI) LookupUser(username string) (*winUser, error) {
	f.record("LookupUser:" + username)
	if f.lookupUserFn != nil {
		return f.lookupUserFn(username)
	}
	return nil, nil
}

func (f *fakeWinAPI) CreateUser(username, password, comment string, flags uint32) error {
	f.record("CreateUser:" + username)
	if f.createUserFn != nil {
		return f.createUserFn(username, password, comment, flags)
	}
	return nil
}

func (f *fakeWinAPI) SetUserPassword(username, password string) error {
	f.record("SetUserPassword:" + username)
	if f.setUserPasswordFn != nil {
		return f.setUserPasswordFn(username, password)
	}
	return nil
}

func (f *fakeWinAPI) SetUserComment(username, comment string) error {
	f.record("SetUserComment:" + username)
	if f.setUserCommentFn != nil {
		return f.setUserCommentFn(username, comment)
	}
	return nil
}

func (f *fakeWinAPI) SetUserFlags(username string, flags uint32) error {
	f.record("SetUserFlags:" + username)
	if f.setUserFlagsFn != nil {
		return f.setUserFlagsFn(username, flags)
	}
	return nil
}

func (f *fakeWinAPI) AddUserToAdministrators(username string) error {
	f.record("AddUserToAdministrators:" + username)
	if f.addUserToAdministratorsFn != nil {
		return f.addUserToAdministratorsFn(username)
	}
	return nil
}

func (f *fakeWinAPI) LogonUser(username, password string) (bool, error) {
	f.record("LogonUser:" + username)
	if f.logonUserFn != nil {
		return f.logonUserFn(username, password)
	}
	return false, nil
}

func (f *fakeWinAPI) HideFromSignInScreen(username string) error {
	f.record("HideFromSignInScreen:" + username)
	if f.hideFromSignInScreenFn != nil {
		return f.hideFromSignInScreenFn(username)
	}
	return nil
}

func (f *fakeWinAPI) ReadSerialCandidates() (string, string, string, error) {
	f.record("ReadSerialCandidates")
	if f.readSerialCandidatesFn != nil {
		return f.readSerialCandidatesFn()
	}
	return "", "", "", nil
}

func TestWindowsCreateNewUser(t *testing.T) {
	var createdComment string
	var createdFlags uint32
	var createdPass string

	api := &fakeWinAPI{
		lookupUserFn: func(username string) (*winUser, error) {
			return nil, nil
		},
		createUserFn: func(username, password, comment string, flags uint32) error {
			createdPass = password
			createdComment = comment
			createdFlags = flags
			return nil
		},
	}
	mgr := &WindowsManager{api: api}

	if err := mgr.EnsureUserAndChangePassword(context.Background(), "golaps-admin", nil, "NewSecretPass!234"); err != nil {
		t.Fatalf("EnsureUserAndChangePassword: %v", err)
	}

	if createdPass != "NewSecretPass!234" {
		t.Fatalf("CreateUser password = %q, want NewSecretPass!234", createdPass)
	}
	if createdComment != managedWindowsAccountComment {
		t.Fatalf("CreateUser comment = %q, want %q", createdComment, managedWindowsAccountComment)
	}
	wantFlags := ufScript | ufNormalAccount | ufDontExpirePasswd | ufPasswdCantChange
	if createdFlags != wantFlags {
		t.Fatalf("CreateUser flags = %#x, want %#x", createdFlags, wantFlags)
	}

	wantCalls := []string{
		"LookupUser:golaps-admin",
		"CreateUser:golaps-admin",
		"AddUserToAdministrators:golaps-admin",
	}
	if strings.Join(api.calls, ",") != strings.Join(wantCalls, ",") {
		t.Fatalf("calls = %v, want %v", api.calls, wantCalls)
	}
}

func TestWindowsSteadyStateCommentMatchReset(t *testing.T) {
	var rotatedPass string
	api := &fakeWinAPI{
		lookupUserFn: func(username string) (*winUser, error) {
			return &winUser{
				Flags:   defaultWindowsUserFlags,
				Comment: managedWindowsAccountComment,
			}, nil
		},
		setUserPasswordFn: func(username, password string) error {
			rotatedPass = password
			return nil
		},
	}
	mgr := &WindowsManager{api: api}

	if err := mgr.EnsureUserAndChangePassword(context.Background(), "golaps-admin", []string{"old-pass"}, "RotatedPass!2345"); err != nil {
		t.Fatalf("EnsureUserAndChangePassword: %v", err)
	}
	if rotatedPass != "RotatedPass!2345" {
		t.Fatalf("SetUserPassword = %q, want RotatedPass!2345", rotatedPass)
	}

	// Steady-state account already has managed comment and normalized flags:
	// no LogonUser, SetUserComment, or SetUserFlags calls should occur.
	wantCalls := []string{
		"LookupUser:golaps-admin",
		"SetUserPassword:golaps-admin",
		"AddUserToAdministrators:golaps-admin",
	}
	if strings.Join(api.calls, ",") != strings.Join(wantCalls, ",") {
		t.Fatalf("calls = %v, want %v", api.calls, wantCalls)
	}
}

func TestWindowsBrownfieldTakeoverViaLiveCredentialProof(t *testing.T) {
	var logonAttempts []string
	var stampedComment string
	var updatedFlags uint32

	api := &fakeWinAPI{
		lookupUserFn: func(username string) (*winUser, error) {
			return &winUser{
				Flags:   ufScript | ufNormalAccount | ufDontExpirePasswd, // missing ufPasswdCantChange, empty comment
				Comment: "",
			}, nil
		},
		logonUserFn: func(username, password string) (bool, error) {
			logonAttempts = append(logonAttempts, password)
			return password == "live-vault-pass", nil
		},
		setUserCommentFn: func(username, comment string) error {
			stampedComment = comment
			return nil
		},
		setUserFlagsFn: func(username string, flags uint32) error {
			updatedFlags = flags
			return nil
		},
	}
	mgr := &WindowsManager{api: api}

	candidates := []string{"", "stale-pending", "stale-pending", "live-vault-pass", "never-tried"}
	if err := mgr.EnsureUserAndChangePassword(context.Background(), "localadmin", candidates, "NextSecurePass!23"); err != nil {
		t.Fatalf("EnsureUserAndChangePassword: %v", err)
	}

	// Empty candidate skipped, duplicate skipped, stops once live-vault-pass succeeds.
	if strings.Join(logonAttempts, ",") != "stale-pending,live-vault-pass" {
		t.Fatalf("logonAttempts = %v, want [stale-pending live-vault-pass]", logonAttempts)
	}
	if stampedComment != managedWindowsAccountComment {
		t.Fatalf("SetUserComment = %q, want %q", stampedComment, managedWindowsAccountComment)
	}
	if updatedFlags != defaultWindowsUserFlags {
		t.Fatalf("SetUserFlags = %#x, want %#x", updatedFlags, defaultWindowsUserFlags)
	}
}

func TestWindowsBrownfieldTakeoverViaAllowExistingTakeover(t *testing.T) {
	var stampedComment string
	var updatedFlags uint32

	api := &fakeWinAPI{
		lookupUserFn: func(username string) (*winUser, error) {
			return &winUser{
				Flags:   ufScript | ufNormalAccount | ufAccountDisable | ufLockout,
				Comment: "Legacy IT Account",
			}, nil
		},
		logonUserFn: func(username, password string) (bool, error) {
			// Simulate disabled/locked account failing LogonUserW with ERROR_ACCOUNT_DISABLED (1331).
			return false, syscall.Errno(1331)
		},
		setUserCommentFn: func(username, comment string) error {
			stampedComment = comment
			return nil
		},
		setUserFlagsFn: func(username string, flags uint32) error {
			updatedFlags = flags
			return nil
		},
	}
	mgr := &WindowsManager{api: api}
	mgr.ConfigureWindows(WindowsOptions{AllowExistingTakeover: true})

	if err := mgr.EnsureUserAndChangePassword(context.Background(), "localadmin", []string{"unknown-old"}, "AdoptedPass!2345"); err != nil {
		t.Fatalf("EnsureUserAndChangePassword with AllowExistingTakeover: %v", err)
	}

	if stampedComment != managedWindowsAccountComment {
		t.Fatalf("stampedComment = %q, want %q", stampedComment, managedWindowsAccountComment)
	}
	if updatedFlags != defaultWindowsUserFlags {
		t.Fatalf("updatedFlags = %#x, want %#x", updatedFlags, defaultWindowsUserFlags)
	}
}

func TestWindowsFailClosedRejectsUnrelatedExistingAccount(t *testing.T) {
	t.Run("wrong candidates and takeover disabled", func(t *testing.T) {
		api := &fakeWinAPI{
			lookupUserFn: func(username string) (*winUser, error) {
				return &winUser{Flags: ufNormalAccount, Comment: "Built-in Helpdesk"}, nil
			},
			logonUserFn: func(username, password string) (bool, error) {
				return false, nil
			},
		}
		mgr := &WindowsManager{api: api}

		secretCandidate := "TopSecretCandidate#1"
		secretNew := "TopSecretNewPass#2"
		err := mgr.EnsureUserAndChangePassword(context.Background(), "localadmin", []string{secretCandidate}, secretNew)
		if err == nil {
			t.Fatal("expected ownership rejection error, got nil")
		}
		if !strings.Contains(err.Error(), "LAPS_ALLOW_EXISTING_TAKEOVER=true") {
			t.Fatalf("ownership error should mention LAPS_ALLOW_EXISTING_TAKEOVER=true, got: %v", err)
		}
		if strings.Contains(err.Error(), secretCandidate) || strings.Contains(err.Error(), secretNew) {
			t.Fatalf("error leaked password secret: %v", err)
		}
		for _, call := range api.calls {
			if strings.HasPrefix(call, "SetUser") || strings.HasPrefix(call, "AddUser") || strings.HasPrefix(call, "HideFrom") {
				t.Fatalf("unexpected mutating call %q after ownership rejection", call)
			}
		}
	})

	t.Run("logon error surfaces without leaking candidate", func(t *testing.T) {
		api := &fakeWinAPI{
			lookupUserFn: func(username string) (*winUser, error) {
				return &winUser{Flags: ufNormalAccount | ufAccountDisable, Comment: ""}, nil
			},
			logonUserFn: func(username, password string) (bool, error) {
				return false, errors.New("account disabled (code 1331)")
			},
		}
		mgr := &WindowsManager{api: api}

		candidate := "SensitiveLegacyPass!9"
		err := mgr.EnsureUserAndChangePassword(context.Background(), "localadmin", []string{candidate}, "NewPass!23456789")
		if err == nil || !strings.Contains(err.Error(), "account disabled") {
			t.Fatalf("expected wrapped logon failure error, got: %v", err)
		}
		if strings.Contains(err.Error(), candidate) {
			t.Fatalf("error leaked candidate secret: %v", err)
		}
	})
}

func TestWindowsFlagNormalizationAndPreservation(t *testing.T) {
	const customExtraFlag uint32 = 0x0088 // e.g. UF_HOMEDIR_REQUIRED | UF_ENCRYPTED_TEXT_PASSWORD_ALLOWED
	initialFlags := ufScript | ufAccountDisable | ufLockout | ufPasswdNotReqd | ufSmartcardRequired | customExtraFlag

	var gotFlags uint32
	setFlagsCalled := false

	api := &fakeWinAPI{
		lookupUserFn: func(username string) (*winUser, error) {
			return &winUser{Flags: initialFlags, Comment: managedWindowsAccountComment}, nil
		},
		setUserFlagsFn: func(username string, flags uint32) error {
			setFlagsCalled = true
			gotFlags = flags
			return nil
		},
	}
	mgr := &WindowsManager{api: api}

	if err := mgr.EnsureUserAndChangePassword(context.Background(), "golaps-admin", nil, "ValidPassword!234"); err != nil {
		t.Fatalf("EnsureUserAndChangePassword: %v", err)
	}
	if !setFlagsCalled {
		t.Fatal("expected SetUserFlags to be called")
	}
	if gotFlags&(ufAccountDisable|ufLockout|ufPasswdNotReqd|ufSmartcardRequired) != 0 {
		t.Fatalf("disable/lockout/passwd-not-reqd/smartcard bits were not cleared: %#x", gotFlags)
	}
	if gotFlags&ufNormalAccount == 0 {
		t.Fatalf("ufNormalAccount was not set: %#x", gotFlags)
	}
	if gotFlags&ufDontExpirePasswd == 0 || gotFlags&ufPasswdCantChange == 0 {
		t.Fatalf("required password flags missing: %#x", gotFlags)
	}
	if gotFlags&customExtraFlag != customExtraFlag {
		t.Fatalf("extra flags %#x were not preserved in %#x", customExtraFlag, gotFlags)
	}
}

func TestWindowsErrPolicyRejectedMapping(t *testing.T) {
	secretPass := "RejectedSecretPass!1"

	for _, code := range []uint32{nerrPasswordTooShort, errorPasswordRestriction} {
		t.Run("CreateUser_windowsAccountError", func(t *testing.T) {
			api := &fakeWinAPI{
				createUserFn: func(username, password, comment string, flags uint32) error {
					return windowsAccountError("NetUserAdd", code, syscall.Errno(code), len(password))
				},
			}
			mgr := &WindowsManager{api: api}
			err := mgr.EnsureUserAndChangePassword(context.Background(), "golaps-admin", nil, secretPass)
			if !errors.Is(err, ErrPolicyRejected) {
				t.Fatalf("code %d: err = %v, want errors.Is(..., ErrPolicyRejected)", code, err)
			}
			if strings.Contains(err.Error(), secretPass) {
				t.Fatalf("policy error leaked password: %v", err)
			}
		})

		t.Run("SetUserPassword_rawErrno", func(t *testing.T) {
			commentCalled := false
			api := &fakeWinAPI{
				lookupUserFn: func(username string) (*winUser, error) {
					return &winUser{Flags: ufNormalAccount, Comment: ""}, nil
				},
				logonUserFn: func(username, password string) (bool, error) {
					return true, nil
				},
				setUserPasswordFn: func(username, password string) error {
					return syscall.Errno(code)
				},
				setUserCommentFn: func(username, comment string) error {
					commentCalled = true
					return nil
				},
			}
			mgr := &WindowsManager{api: api}
			err := mgr.EnsureUserAndChangePassword(context.Background(), "golaps-admin", []string{"old"}, secretPass)
			if !errors.Is(err, ErrPolicyRejected) {
				t.Fatalf("code %d raw errno: err = %v, want ErrPolicyRejected", code, err)
			}
			if commentCalled {
				t.Fatal("SetUserComment must not run when SetUserPassword fails with policy rejection")
			}
		})
	}

	// Non-policy error (ERROR_ACCESS_DENIED = 5) must NOT match ErrPolicyRejected.
	otherErr := windowsAccountError("NetUserSetInfo", 5, syscall.Errno(5), len(secretPass))
	if errors.Is(otherErr, ErrPolicyRejected) {
		t.Fatalf("win32 code 5 must not wrap ErrPolicyRejected: %v", otherErr)
	}
}

func TestWindowsLocalizedAdministratorsSIDResolution(t *testing.T) {
	for _, localizedGroup := range []string{"Administratoren", "Administrateurs", "Администраторы"} {
		t.Run(localizedGroup, func(t *testing.T) {
			var gotGroup, gotMember string
			err := addUserToAdministratorsWith(
				"golaps-admin",
				func() (string, error) { return localizedGroup, nil },
				func(group, member string) (uint32, error) {
					gotGroup = group
					gotMember = member
					return errorMemberInAlias, syscall.Errno(errorMemberInAlias) // 1378: already a member
				},
			)
			if err != nil {
				t.Fatalf("expected ERROR_MEMBER_IN_ALIAS (1378) to succeed idempotently, got: %v", err)
			}
			if gotGroup != localizedGroup || gotMember != "golaps-admin" {
				t.Fatalf("got (%q, %q), want (%q, %q)", gotGroup, gotMember, localizedGroup, "golaps-admin")
			}
		})
	}

	t.Run("SID lookup error", func(t *testing.T) {
		err := addUserToAdministratorsWith(
			"golaps-admin",
			func() (string, error) { return "", errors.New("LookupAccountSid failed") },
			func(group, member string) (uint32, error) { return 0, nil },
		)
		if err == nil || !strings.Contains(err.Error(), "LookupAccountSid") {
			t.Fatalf("expected SID lookup error, got: %v", err)
		}
	})

	t.Run("NetLocalGroupAddMembers error", func(t *testing.T) {
		err := addUserToAdministratorsWith(
			"golaps-admin",
			func() (string, error) { return "Administrators", nil },
			func(group, member string) (uint32, error) { return 1387, syscall.Errno(1387) },
		)
		if err == nil || !strings.Contains(err.Error(), "1387") {
			t.Fatalf("expected win32 code 1387 error, got: %v", err)
		}
	})
}

func TestWindowsUserListHideFromSignInToggle(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		hidden := false
		api := &fakeWinAPI{
			hideFromSignInScreenFn: func(username string) error {
				hidden = true
				return nil
			},
		}
		mgr := &WindowsManager{api: api}
		if err := mgr.EnsureUserAndChangePassword(context.Background(), "golaps-admin", nil, "ValidPassword!234"); err != nil {
			t.Fatalf("EnsureUserAndChangePassword: %v", err)
		}
		if hidden {
			t.Fatal("HideFromSignInScreen should not be called when HideFromSignIn is false")
		}
	})

	t.Run("enabled via ConfigureWindows", func(t *testing.T) {
		var hiddenUser string
		api := &fakeWinAPI{
			hideFromSignInScreenFn: func(username string) error {
				hiddenUser = username
				return nil
			},
		}
		mgr := &WindowsManager{api: api}
		mgr.ConfigureWindows(WindowsOptions{HideFromSignIn: true})

		if err := mgr.EnsureUserAndChangePassword(context.Background(), "golaps-admin", nil, "ValidPassword!234"); err != nil {
			t.Fatalf("EnsureUserAndChangePassword: %v", err)
		}
		if hiddenUser != "golaps-admin" {
			t.Fatalf("hiddenUser = %q, want golaps-admin", hiddenUser)
		}
	})

	t.Run("UserList registry error surfaces", func(t *testing.T) {
		api := &fakeWinAPI{
			hideFromSignInScreenFn: func(username string) error {
				return errors.New("registry access denied")
			},
		}
		mgr := &WindowsManager{api: api}
		mgr.ConfigureWindows(WindowsOptions{HideFromSignIn: true})

		err := mgr.EnsureUserAndChangePassword(context.Background(), "golaps-admin", nil, "ValidPassword!234")
		if err == nil || !strings.Contains(err.Error(), "sign-in screen") {
			t.Fatalf("expected sign-in screen error, got: %v", err)
		}
	})
}

func TestWindowsVerifyPasswordAndLogonUserClassification(t *testing.T) {
	if ok, err := classifyLogonUserResult(true, 0, nil); !ok || err != nil {
		t.Fatalf("classifyLogonUserResult(true) = (%v, %v), want (true, nil)", ok, err)
	}
	for _, badPassCode := range []uint32{errorLogonFailure, errorWrongPassword} {
		if ok, err := classifyLogonUserResult(false, badPassCode, syscall.Errno(badPassCode)); ok || err != nil {
			t.Fatalf("classifyLogonUserResult(code %d) = (%v, %v), want (false, nil)", badPassCode, ok, err)
		}
	}
	if ok, err := classifyLogonUserResult(false, 1331, syscall.Errno(1331)); ok || err == nil {
		t.Fatalf("classifyLogonUserResult(code 1331) = (%v, %v), want (false, error)", ok, err)
	}

	logonCalled := false
	api := &fakeWinAPI{
		logonUserFn: func(username, password string) (bool, error) {
			logonCalled = true
			return password == "correct-pass", nil
		},
	}
	mgr := &WindowsManager{api: api}

	// Empty password must return (false, nil) without touching LogonUserW.
	ok, err := mgr.VerifyPassword(context.Background(), "golaps-admin", "")
	if ok || err != nil || logonCalled {
		t.Fatalf("VerifyPassword(empty) = (%v, %v), logonCalled=%v, want (false, nil, false)", ok, err, logonCalled)
	}

	ok, err = mgr.VerifyPassword(context.Background(), "golaps-admin", "wrong-pass")
	if ok || err != nil {
		t.Fatalf("VerifyPassword(wrong) = (%v, %v), want (false, nil)", ok, err)
	}

	ok, err = mgr.VerifyPassword(context.Background(), "golaps-admin", "correct-pass")
	if !ok || err != nil {
		t.Fatalf("VerifyPassword(correct) = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestWindowsVerifyLogonWithFallback(t *testing.T) {
	t.Run("network denied falls back to interactive", func(t *testing.T) {
		var tried []uint32
		ok, err := verifyLogonWithFallback(func(logonType uint32) (bool, uint32, error) {
			tried = append(tried, logonType)
			if logonType == logon32LogonNetwork {
				return false, errorLogonTypeNotGranted, syscall.Errno(errorLogonTypeNotGranted)
			}
			return true, 0, nil
		})
		if !ok || err != nil {
			t.Fatalf("got (%v, %v), want (true, nil)", ok, err)
		}
		if len(tried) != 2 || tried[0] != logon32LogonNetwork || tried[1] != logon32LogonInteractive {
			t.Fatalf("tried = %v, want [%d %d]", tried, logon32LogonNetwork, logon32LogonInteractive)
		}
	})

	t.Run("network and interactive denied falls back to batch", func(t *testing.T) {
		var tried []uint32
		ok, err := verifyLogonWithFallback(func(logonType uint32) (bool, uint32, error) {
			tried = append(tried, logonType)
			if logonType == logon32LogonBatch {
				return true, 0, nil
			}
			return false, errorLogonTypeNotGranted, syscall.Errno(errorLogonTypeNotGranted)
		})
		if !ok || err != nil {
			t.Fatalf("got (%v, %v), want (true, nil)", ok, err)
		}
		if len(tried) != 3 || tried[2] != logon32LogonBatch {
			t.Fatalf("tried = %v, want network -> interactive -> batch", tried)
		}
	})

	t.Run("wrong password stops without extra logon types", func(t *testing.T) {
		var tried []uint32
		ok, err := verifyLogonWithFallback(func(logonType uint32) (bool, uint32, error) {
			tried = append(tried, logonType)
			return false, errorLogonFailure, syscall.Errno(errorLogonFailure)
		})
		if ok || err != nil {
			t.Fatalf("got (%v, %v), want (false, nil)", ok, err)
		}
		if len(tried) != 1 || tried[0] != logon32LogonNetwork {
			t.Fatalf("tried = %v, want only network logon", tried)
		}
	})

	t.Run("all logon types denied surfaces 1385 error", func(t *testing.T) {
		ok, err := verifyLogonWithFallback(func(logonType uint32) (bool, uint32, error) {
			return false, errorLogonTypeNotGranted, syscall.Errno(errorLogonTypeNotGranted)
		})
		if ok || err == nil || !strings.Contains(err.Error(), "1385") {
			t.Fatalf("got (%v, %v), want 1385 error", ok, err)
		}
	})
}

func buildRawSMBIOSBuffer(major, minor byte, serial string, uuidBytes [16]byte) []byte {
	var table []byte

	// Prepend a Type 0 (BIOS Information) structure with no strings (\x00\x00) to verify multi-struct walking.
	table = append(table,
		0, 6, 0x00, 0x00, // Type 0, Length 6, Handle 0
		0x00, 0x00, // Formatted payload
		0x00, 0x00, // Empty string set
	)

	// Type 1 (System Information): Header (4 bytes) + Formatted (21 bytes = Length 25 = 0x19).
	type1 := make([]byte, 25)
	type1[0] = 1    // Type 1
	type1[1] = 25   // Length
	type1[2] = 0x01 // Handle LSB
	type1[3] = 0x00 // Handle MSB
	type1[4] = 1    // Manufacturer -> string #1
	type1[5] = 2    // Product Name -> string #2
	type1[6] = 0    // Version -> none
	if serial != "" {
		type1[7] = 3 // Serial Number -> string #3
	}
	copy(type1[8:24], uuidBytes[:])
	type1[24] = 0x06 // Wake-up Type
	table = append(table, type1...)

	// String set for Type 1:
	table = append(table, []byte("Contoso\x00")...)
	table = append(table, []byte("Workstation\x00")...)
	if serial != "" {
		table = append(table, []byte(serial+"\x00")...)
	}
	table = append(table, 0x00) // End of string set

	// Type 127 (End-of-Table):
	table = append(table, 127, 4, 0xFF, 0x00, 0x00, 0x00)

	raw := make([]byte, rawSMBIOSDataHeaderSize+len(table))
	raw[1] = major
	raw[2] = minor
	binary.LittleEndian.PutUint32(raw[4:8], uint32(len(table)))
	copy(raw[rawSMBIOSDataHeaderSize:], table)
	return raw
}

func TestWindowsGetSystemInfoAndSMBIOSFallback(t *testing.T) {
	// Little-endian wire bytes for 7967FCD2-0CE4-4C0E-AE6C-F66536181D11 (SMBIOS >= 2.6).
	leUUID := [16]byte{
		0xD2, 0xFC, 0x67, 0x79,
		0xE4, 0x0C,
		0x0E, 0x4C,
		0xAE, 0x6C,
		0xF6, 0x65, 0x36, 0x18, 0x1D, 0x11,
	}

	t.Run("SMBIOS 3.2 Type 1 serial and little-endian UUID", func(t *testing.T) {
		raw := buildRawSMBIOSBuffer(3, 2, "PF2SMBIOS9", leUUID)
		got, err := parseRawSMBIOS(raw)
		if err != nil {
			t.Fatalf("parseRawSMBIOS: %v", err)
		}
		if got.BIOS != "PF2SMBIOS9" || got.CSP != "PF2SMBIOS9" {
			t.Fatalf("BIOS/CSP = %q/%q, want PF2SMBIOS9", got.BIOS, got.CSP)
		}
		if got.UUID != "7967FCD2-0CE4-4C0E-AE6C-F66536181D11" {
			t.Fatalf("UUID = %q, want 7967FCD2-0CE4-4C0E-AE6C-F66536181D11", got.UUID)
		}
	})

	t.Run("SMBIOS 2.4 legacy big-endian UUID and all-FF rejection", func(t *testing.T) {
		beUUID := [16]byte{
			0x79, 0x67, 0xFC, 0xD2,
			0x0C, 0xE4,
			0x4C, 0x0E,
			0xAE, 0x6C,
			0xF6, 0x65, 0x36, 0x18, 0x1D, 0x11,
		}
		got, err := parseRawSMBIOS(buildRawSMBIOSBuffer(2, 4, "", beUUID))
		if err != nil {
			t.Fatalf("parseRawSMBIOS 2.4: %v", err)
		}
		if got.UUID != "7967FCD2-0CE4-4C0E-AE6C-F66536181D11" {
			t.Fatalf("SMBIOS 2.4 UUID = %q, want 7967FCD2-0CE4-4C0E-AE6C-F66536181D11", got.UUID)
		}

		var allFF [16]byte
		for i := range allFF {
			allFF[i] = 0xFF
		}
		gotFF, err := parseRawSMBIOS(buildRawSMBIOSBuffer(3, 0, "Default string", allFF))
		if err != nil {
			t.Fatalf("parseRawSMBIOS allFF: %v", err)
		}
		if gotFF.UUID != "" {
			t.Fatalf("all-FF UUID should be ignored, got %q", gotFF.UUID)
		}
	})

	t.Run("WMI valid skips SMBIOS; WMI failure or placeholder falls back to SMBIOS", func(t *testing.T) {
		smbiosCalled := false
		bios, csp, uuid, err := resolveSerialCandidates(
			func() (windowsSerialCandidates, error) {
				return windowsSerialCandidates{BIOS: "WMI-SER-01"}, nil
			},
			func() (windowsSerialCandidates, error) {
				smbiosCalled = true
				return windowsSerialCandidates{BIOS: "SMBIOS-SER-01"}, nil
			},
		)
		if err != nil || bios != "WMI-SER-01" || smbiosCalled {
			t.Fatalf("WMI primary = (%q, %q, %q, %v), smbiosCalled=%v", bios, csp, uuid, err, smbiosCalled)
		}

		// WMI returns placeholders -> SMBIOS supplies valid UUID.
		bios, csp, uuid, err = resolveSerialCandidates(
			func() (windowsSerialCandidates, error) {
				return windowsSerialCandidates{BIOS: "Default string", CSP: "To be filled by O.E.M."}, nil
			},
			func() (windowsSerialCandidates, error) {
				return parseRawSMBIOS(buildRawSMBIOSBuffer(3, 3, "To be filled by O.E.M.", leUUID))
			},
		)
		if err != nil || uuid != "7967FCD2-0CE4-4C0E-AE6C-F66536181D11" {
			t.Fatalf("placeholder fallback = (%q, %q, %q, %v)", bios, csp, uuid, err)
		}
	})

	t.Run("GetSystemInfo end-to-end with hostname fallback", func(t *testing.T) {
		api := &fakeWinAPI{
			readSerialCandidatesFn: func() (string, string, string, error) {
				return "To be filled by O.E.M.", "None", "7967FCD2-0CE4-4C0E-AE6C-F66536181D11", nil
			},
		}
		mgr := &WindowsManager{
			api:      api,
			hostname: func() (string, error) { return "", errors.New("hostname unavailable") },
		}
		host, serial, err := mgr.GetSystemInfo(context.Background())
		if err != nil {
			t.Fatalf("GetSystemInfo: %v", err)
		}
		if host != "UnknownHost" {
			t.Fatalf("host = %q, want UnknownHost", host)
		}
		if serial != "7967FCD2-0CE4-4C0E-AE6C-F66536181D11" {
			t.Fatalf("serial = %q, want UUID fallback", serial)
		}
	})

	t.Run("malformed SMBIOS buffers fail safely", func(t *testing.T) {
		for _, bad := range [][]byte{
			nil,
			{0, 3, 2},
			{0, 3, 2, 0, 0xFF, 0, 0, 0},          // length exceeds buffer
			{0, 3, 2, 0, 4, 0, 0, 0, 1, 2, 0, 0}, // structLen < 4
		} {
			if _, err := parseRawSMBIOS(bad); err == nil {
				t.Fatalf("expected error for malformed SMBIOS buffer %x", bad)
			}
		}
	})
}

func TestWindowsRecoverPanicContainment(t *testing.T) {
	panicSecret := "MustNotLeakOnPanic!99"
	api := &fakeWinAPI{
		lookupUserFn: func(username string) (*winUser, error) {
			panic("simulated syscall fault")
		},
		logonUserFn: func(username, password string) (bool, error) {
			panic(42)
		},
		readSerialCandidatesFn: func() (string, string, string, error) {
			panic("simulated COM fault")
		},
	}
	mgr := &WindowsManager{
		api:      api,
		hostname: func() (string, error) { return "WIN-HOST01", nil },
	}

	err := mgr.EnsureUserAndChangePassword(context.Background(), "golaps-admin", []string{panicSecret}, panicSecret)
	if err == nil || !strings.Contains(err.Error(), "panic in Windows EnsureUserAndChangePassword") {
		t.Fatalf("EnsureUserAndChangePassword panic error = %v", err)
	}
	if strings.Contains(err.Error(), panicSecret) {
		t.Fatalf("panic error leaked secret: %v", err)
	}

	ok, err := mgr.VerifyPassword(context.Background(), "golaps-admin", panicSecret)
	if ok || err == nil || !strings.Contains(err.Error(), "panic in Windows VerifyPassword") {
		t.Fatalf("VerifyPassword panic = (%v, %v)", ok, err)
	}
	if strings.Contains(err.Error(), panicSecret) {
		t.Fatalf("VerifyPassword panic leaked secret: %v", err)
	}

	host, serial, err := mgr.GetSystemInfo(context.Background())
	if err == nil || !strings.Contains(err.Error(), "panic in Windows GetSystemInfo") || serial != "" || host != "WIN-HOST01" {
		t.Fatalf("GetSystemInfo panic = (%q, %q, %v)", host, serial, err)
	}
}

func TestWindowsErrorPathsAndManagerDefaults(t *testing.T) {
	var nilMgr *WindowsManager
	nilMgr.ConfigureWindows(WindowsOptions{HideFromSignIn: true})
	if err := nilMgr.EnsureUserAndChangePassword(context.Background(), "admin", nil, "Pass!23456789012"); err == nil {
		t.Fatal("expected error for nil WindowsManager")
	}

	mgr := &WindowsManager{api: &fakeWinAPI{}}
	if got := mgr.ManageSecureToken(context.Background(), "admin", "pass", nil); got != "N/A (Windows)" {
		t.Fatalf("ManageSecureToken = %q, want N/A (Windows)", got)
	}
	if err := mgr.Preflight(context.Background(), "admin", ""); err != nil {
		t.Fatalf("Preflight = %v, want nil", err)
	}
	if !mgr.CleanupLegacyAdmin(context.Background(), "admin") {
		t.Fatal("CleanupLegacyAdmin = false, want true")
	}
	mgr.SetBridgeEscrow(nil)
	if err := mgr.DeleteServiceAccountToken(context.Background()); err != nil {
		t.Fatalf("DeleteServiceAccountToken = %v, want nil", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := mgr.EnsureUserAndChangePassword(ctx, "admin", nil, "Pass!23456789012"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled EnsureUserAndChangePassword = %v", err)
	}
	if _, err := mgr.VerifyPassword(ctx, "admin", "Pass!23456789012"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled VerifyPassword = %v", err)
	}
	if _, _, err := mgr.GetSystemInfo(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled GetSystemInfo = %v", err)
	}
}

func FuzzParseRawSMBIOS(f *testing.F) {
	leUUID := [16]byte{0xD2, 0xFC, 0x67, 0x79, 0xE4, 0x0C, 0x0E, 0x4C, 0xAE, 0x6C, 0xF6, 0x65, 0x36, 0x18, 0x1D, 0x11}
	f.Add(buildRawSMBIOSBuffer(3, 2, "PF2ABCDE", leUUID))
	f.Add(buildRawSMBIOSBuffer(2, 4, "", leUUID))
	f.Add([]byte{0, 3, 2, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = parseRawSMBIOS(raw)
	})
}
