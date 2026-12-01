// Copyright 2026 Aleksandr Mikheenko
// SPDX-License-Identifier: MIT

package osmgmt

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"syscall"
	"unicode"
)

const (
	managedWindowsAccountComment = "GoLAPS managed local administrator"

	// Windows user account control flags (lmaccess.h).
	ufScript            uint32 = 0x0001
	ufAccountDisable    uint32 = 0x0002
	ufLockout           uint32 = 0x0010
	ufPasswdNotReqd     uint32 = 0x0020
	ufPasswdCantChange  uint32 = 0x0040
	ufNormalAccount     uint32 = 0x0200
	ufDontExpirePasswd  uint32 = 0x10000
	ufSmartcardRequired uint32 = 0x40000

	defaultWindowsUserFlags = ufScript | ufNormalAccount | ufDontExpirePasswd | ufPasswdCantChange

	userPrivUser uint32 = 1 // USER_PRIV_USER

	userInfoPasswordOnly uint32 = 1003 // USER_INFO_1003
	userInfoCommentOnly  uint32 = 1007 // USER_INFO_1007
	userInfoFlagsOnly    uint32 = 1008 // USER_INFO_1008

	errorWrongPassword       uint32 = 1323 // ERROR_WRONG_PASSWORD
	errorPasswordRestriction uint32 = 1325 // ERROR_PASSWORD_RESTRICTION
	errorLogonFailure        uint32 = 1326 // ERROR_LOGON_FAILURE
	errorMemberInAlias       uint32 = 1378 // ERROR_MEMBER_IN_ALIAS
	errorLogonTypeNotGranted uint32 = 1385 // ERROR_LOGON_TYPE_NOT_GRANTED
	nerrUserNotFound         uint32 = 2221 // NERR_UserNotFound
	nerrPasswordTooShort     uint32 = 2245 // NERR_PasswordTooShort

	logon32LogonInteractive uint32 = 2 // LOGON32_LOGON_INTERACTIVE
	logon32LogonNetwork     uint32 = 3 // LOGON32_LOGON_NETWORK
	logon32LogonBatch       uint32 = 4 // LOGON32_LOGON_BATCH
	logon32ProviderDefault  uint32 = 0 // LOGON32_PROVIDER_DEFAULT

	logonUIHiddenAccountsKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList`

	firmwareTableProviderSigRSMB uint32 = 0x52534d42 // 'RSMB'
	rawSMBIOSDataHeaderSize             = 8
)

var windowsSerialPlaceholders = []string{
	"Unknown",
	"To be filled by O.E.M.",
	"Default string",
	"0",
	"System Serial Number",
	"Chassis Serial Number",
	"Board Serial Number",
	"Not Specified",
	"None",
	"N/A",
}

// winUser holds the subset of USER_INFO_1 needed to verify ownership and account state.
type winUser struct {
	Flags   uint32
	Comment string
}

// winAPI abstracts Win32 NetAPI, Advapi32, Registry, and WMI/SMBIOS calls so all
// Windows provisioning and brownfield logic can be tested across platforms.
type winAPI interface {
	LookupUser(username string) (*winUser, error)
	CreateUser(username, password, comment string, flags uint32) error
	SetUserPassword(username, password string) error
	SetUserComment(username, comment string) error
	SetUserFlags(username string, flags uint32) error
	AddUserToAdministrators(username string) error
	LogonUser(username, password string) (bool, error)
	HideFromSignInScreen(username string) error
	ReadSerialCandidates() (biosSerial, cspIdentifying, cspUUID string, err error)
}

// WindowsManager manages local administrator accounts on Windows via native Win32 APIs.
type WindowsManager struct {
	api      winAPI
	opts     WindowsOptions
	hostname func() (string, error)
}

var (
	_ Manager             = (*WindowsManager)(nil)
	_ WindowsConfigurator = (*WindowsManager)(nil)
)

// ConfigureWindows applies Windows-specific provisioning options.
func (w *WindowsManager) ConfigureWindows(opts WindowsOptions) {
	if w == nil {
		return
	}
	w.opts = opts
}

// winCodeError preserves a raw Win32/NetAPI numeric status code alongside its underlying error.
type winCodeError struct {
	Op   string
	Code uint32
	Err  error
}

func (e *winCodeError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s (win32 code %d): %v", e.Op, e.Code, e.Err)
	}
	return fmt.Sprintf("%s (win32 code %d)", e.Op, e.Code)
}

func (e *winCodeError) Unwrap() error {
	return e.Err
}

func isWindowsPolicyRejectionCode(code uint32) bool {
	return code == nerrPasswordTooShort || code == errorPasswordRestriction
}

// windowsAccountError translates a non-zero NetAPI status code into a descriptive error,
// wrapping ErrPolicyRejected on Win32 password policy rejections (2245 / 1325).
func windowsAccountError(op string, code uint32, cause error, passwordLen int) error {
	if isWindowsPolicyRejectionCode(code) {
		return fmt.Errorf(
			"%s: win32 code %d rejected the generated %d-character password (check local password policy or custom password filter): %w",
			op, code, passwordLen, ErrPolicyRejected,
		)
	}
	return &winCodeError{Op: op, Code: code, Err: cause}
}

func wrapWindowsPasswordOpError(op string, passwordLen int, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrPolicyRejected) {
		return fmt.Errorf("%s: %w", op, err)
	}
	var wce *winCodeError
	if errors.As(err, &wce) && isWindowsPolicyRejectionCode(wce.Code) {
		return windowsAccountError(op, wce.Code, err, passwordLen)
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && isWindowsPolicyRejectionCode(uint32(errno)) {
		return windowsAccountError(op, uint32(errno), err, passwordLen)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func normalizeWindowsUserFlags(current uint32) uint32 {
	return (current &^ (ufAccountDisable | ufLockout | ufPasswdNotReqd | ufSmartcardRequired)) | ufNormalAccount | ufDontExpirePasswd | ufPasswdCantChange
}

func addUserToAdministratorsWith(
	username string,
	resolveGroup func() (string, error),
	addMember func(group, member string) (uint32, error),
) error {
	groupName, err := resolveGroup()
	if err != nil {
		return err
	}
	if strings.TrimSpace(groupName) == "" {
		return errors.New("resolved Administrators group name is empty")
	}
	code, err := addMember(groupName, username)
	if code == 0 || code == errorMemberInAlias {
		return nil
	}
	if err != nil {
		return fmt.Errorf("adding %s to %s (win32 code %d): %w", username, groupName, code, err)
	}
	return fmt.Errorf("adding %s to %s failed with win32 code %d", username, groupName, code)
}

var windowsLogonTypes = []uint32{
	logon32LogonNetwork,
	logon32LogonInteractive,
	logon32LogonBatch,
}

// verifyLogonWithFallback retries with interactive and batch logon when policy denies network logon (1385).
func verifyLogonWithFallback(attempt func(logonType uint32) (bool, uint32, error)) (bool, error) {
	var succeeded bool
	var code uint32
	var callErr error
	for _, logonType := range windowsLogonTypes {
		succeeded, code, callErr = attempt(logonType)
		if succeeded || code != errorLogonTypeNotGranted {
			return classifyLogonUserResult(succeeded, code, callErr)
		}
	}
	return classifyLogonUserResult(succeeded, code, callErr)
}

func classifyLogonUserResult(succeeded bool, code uint32, callErr error) (bool, error) {
	if succeeded {
		return true, nil
	}
	if code == errorLogonFailure || code == errorWrongPassword {
		return false, nil
	}
	if callErr != nil {
		return false, fmt.Errorf("LogonUserW failed (win32 code %d): %w", code, callErr)
	}
	return false, fmt.Errorf("LogonUserW failed with win32 code %d", code)
}

func (w *WindowsManager) verifyExistingOwnership(user string, existing *winUser, candidates []string) (string, error) {
	if existing.Comment == managedWindowsAccountComment {
		return "managed comment", nil
	}

	var firstLogonErr error
	seen := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		if candidate == "" || seen[candidate] {
			continue
		}
		seen[candidate] = true
		ok, err := w.api.LogonUser(user, candidate)
		if err == nil && ok {
			return "verified live credential", nil
		}
		if err != nil && firstLogonErr == nil {
			firstLogonErr = err
		}
	}

	if w.opts.AllowExistingTakeover {
		return "explicit takeover opt-in", nil
	}

	if firstLogonErr != nil {
		return "", fmt.Errorf(
			"existing local account %q is not marked as GoLAPS-managed and live credential verification failed (%w); set LAPS_ALLOW_EXISTING_TAKEOVER=true only if GoLAPS should take over this account",
			user, firstLogonErr,
		)
	}
	return "", fmt.Errorf(
		"existing local account %q was not created by GoLAPS and did not authenticate with any known credential; refusing to take it over without LAPS_ALLOW_EXISTING_TAKEOVER=true",
		user,
	)
}

func (w *WindowsManager) EnsureUserAndChangePassword(ctx context.Context, user string, candidates []string, newPass string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic in Windows EnsureUserAndChangePassword for %s: %v", user, r)
		}
	}()

	if err := ctx.Err(); err != nil {
		return err
	}
	if w == nil || w.api == nil {
		return errors.New("windows API backend is not configured")
	}
	if strings.TrimSpace(user) == "" {
		return errors.New("target Windows username must not be empty")
	}
	if newPass == "" {
		return errors.New("new password must not be empty")
	}

	existing, err := w.api.LookupUser(user)
	if err != nil {
		return fmt.Errorf("looking up Windows user %s: %w", user, err)
	}

	if existing == nil {
		if err := w.api.CreateUser(user, newPass, managedWindowsAccountComment, defaultWindowsUserFlags); err != nil {
			return wrapWindowsPasswordOpError(fmt.Sprintf("creating Windows user %s", user), len(newPass), err)
		}
		log.Printf("[INFO] %s: ACCOUNT_CREATED\n", user)
	} else {
		ownershipReason, err := w.verifyExistingOwnership(user, existing, candidates)
		if err != nil {
			return err
		}
		if err := w.api.SetUserPassword(user, newPass); err != nil {
			return wrapWindowsPasswordOpError(fmt.Sprintf("resetting password for Windows user %s", user), len(newPass), err)
		}
		if existing.Comment != managedWindowsAccountComment {
			if err := w.api.SetUserComment(user, managedWindowsAccountComment); err != nil {
				return fmt.Errorf("setting managed comment on Windows user %s: %w", user, err)
			}
		}
		desiredFlags := normalizeWindowsUserFlags(existing.Flags)
		if desiredFlags != existing.Flags {
			if err := w.api.SetUserFlags(user, desiredFlags); err != nil {
				return fmt.Errorf("updating account flags for Windows user %s: %w", user, err)
			}
		}
		log.Printf("[INFO] %s: PASSWORD_ROTATED (%s)\n", user, ownershipReason)
	}

	if err := w.api.AddUserToAdministrators(user); err != nil {
		return fmt.Errorf("adding Windows user %s to local Administrators: %w", user, err)
	}

	if w.opts.HideFromSignIn {
		if err := w.api.HideFromSignInScreen(user); err != nil {
			return fmt.Errorf("hiding Windows user %s from sign-in screen: %w", user, err)
		}
	}

	return nil
}

func (w *WindowsManager) VerifyPassword(ctx context.Context, user, pass string) (ok bool, err error) {
	defer func() {
		if r := recover(); r != nil {
			ok = false
			err = fmt.Errorf("panic in Windows VerifyPassword for %s: %v", user, r)
		}
	}()

	if err := ctx.Err(); err != nil {
		return false, err
	}
	if w == nil || w.api == nil {
		return false, errors.New("windows API backend is not configured")
	}
	if strings.TrimSpace(user) == "" {
		return false, errors.New("target Windows username must not be empty")
	}
	if pass == "" {
		return false, nil
	}
	return w.api.LogonUser(user, pass)
}

func (w *WindowsManager) GetSystemInfo(ctx context.Context) (hostname, serial string, err error) {
	defer func() {
		if r := recover(); r != nil {
			serial = ""
			err = fmt.Errorf("panic in Windows GetSystemInfo: %v", r)
		}
	}()

	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if w == nil || w.api == nil {
		return "", "", errors.New("windows API backend is not configured")
	}

	hostFn := w.hostname
	if hostFn == nil {
		hostFn = os.Hostname
	}
	resolvedHost, hostErr := hostFn()
	if hostErr != nil || strings.TrimSpace(resolvedHost) == "" {
		hostname = "UnknownHost"
	} else {
		hostname = resolvedHost
	}

	biosSerial, cspIdentifying, cspUUID, err := w.api.ReadSerialCandidates()
	if err != nil {
		return hostname, "", fmt.Errorf("could not read the machine serial: %w", err)
	}
	serial, err = pickWindowsSerialCandidates(biosSerial, cspIdentifying, cspUUID)
	if err != nil {
		return hostname, "", err
	}
	return hostname, serial, nil
}

func (w *WindowsManager) ManageSecureToken(ctx context.Context, targetUser, newPass string, availableCreds map[string]string) string {
	return "N/A (Windows)"
}

func (w *WindowsManager) Preflight(ctx context.Context, user, probeURL string) error {
	return nil
}

func (w *WindowsManager) CleanupLegacyAdmin(ctx context.Context, targetUser string) bool {
	return true
}

func (w *WindowsManager) SetBridgeEscrow(escrow BridgeEscrow) {}

func (w *WindowsManager) DeleteServiceAccountToken(ctx context.Context) error {
	return nil
}

type windowsSerialCandidates struct {
	BIOS string
	CSP  string
	UUID string
}

func (c windowsSerialCandidates) hasValidCandidate() bool {
	for _, v := range []string{c.BIOS, c.CSP, c.UUID} {
		if _, err := validateWindowsSerial(v); err == nil {
			return true
		}
	}
	return false
}

func chooseSerialCandidate(primary, fallback string) string {
	if _, err := validateWindowsSerial(primary); err == nil {
		return primary
	}
	if _, err := validateWindowsSerial(fallback); err == nil {
		return fallback
	}
	if strings.TrimSpace(primary) != "" {
		return primary
	}
	return fallback
}

// resolveSerialCandidates queries WMI first and falls back to raw SMBIOS firmware
// tables whenever WMI fails or returns only empty/placeholder identifiers.
func resolveSerialCandidates(
	fetchWMI func() (windowsSerialCandidates, error),
	fetchSMBIOS func() (windowsSerialCandidates, error),
) (biosSerial, cspIdentifying, cspUUID string, err error) {
	wmiVals, wmiErr := fetchWMI()
	if wmiErr == nil && wmiVals.hasValidCandidate() {
		return wmiVals.BIOS, wmiVals.CSP, wmiVals.UUID, nil
	}

	smbiosVals, smbiosErr := fetchSMBIOS()
	if wmiErr != nil && smbiosErr != nil {
		return "", "", "", fmt.Errorf("WMI serial lookup failed (%v) and SMBIOS fallback failed: %w", wmiErr, smbiosErr)
	}
	if smbiosErr != nil {
		return wmiVals.BIOS, wmiVals.CSP, wmiVals.UUID, nil
	}
	if wmiErr != nil {
		return smbiosVals.BIOS, smbiosVals.CSP, smbiosVals.UUID, nil
	}

	return chooseSerialCandidate(wmiVals.BIOS, smbiosVals.BIOS),
		chooseSerialCandidate(wmiVals.CSP, smbiosVals.CSP),
		chooseSerialCandidate(wmiVals.UUID, smbiosVals.UUID),
		nil
}

func isAllByte(buf []byte, target byte) bool {
	for _, b := range buf {
		if b != target {
			return false
		}
	}
	return true
}

// parseRawSMBIOS decodes a Windows RawSMBIOSData buffer returned by
// GetSystemFirmwareTable('RSMB', 0) and extracts Type 1 (System Information)
// SerialNumber and UUID values following DMTF SMBIOS endianness rules.
func parseRawSMBIOS(raw []byte) (windowsSerialCandidates, error) {
	if len(raw) < rawSMBIOSDataHeaderSize {
		return windowsSerialCandidates{}, fmt.Errorf("SMBIOS buffer too short: got %d bytes, want at least %d", len(raw), rawSMBIOSDataHeaderSize)
	}

	major := raw[1]
	minor := raw[2]
	tableLen := binary.LittleEndian.Uint32(raw[4:8])
	if uint64(rawSMBIOSDataHeaderSize)+uint64(tableLen) > uint64(len(raw)) {
		return windowsSerialCandidates{}, fmt.Errorf("SMBIOS table length %d exceeds buffer size %d", tableLen, len(raw)-rawSMBIOSDataHeaderSize)
	}

	table := raw[rawSMBIOSDataHeaderSize : rawSMBIOSDataHeaderSize+int(tableLen)]
	var out windowsSerialCandidates
	foundType1 := false

	offset := 0
	for offset+4 <= len(table) {
		structType := table[offset]
		structLen := int(table[offset+1])
		if structLen < 4 || offset+structLen > len(table) {
			if foundType1 {
				break
			}
			return windowsSerialCandidates{}, fmt.Errorf("malformed SMBIOS structure header at offset %d (len=%d)", offset, structLen)
		}

		formatted := table[offset+4 : offset+structLen]
		strPos := offset + structLen
		if strPos+2 > len(table) {
			if foundType1 {
				break
			}
			return windowsSerialCandidates{}, fmt.Errorf("truncated SMBIOS string set at offset %d", strPos)
		}

		var strs []string
		var nextOffset int
		if table[strPos] == 0 && table[strPos+1] == 0 {
			nextOffset = strPos + 2
		} else {
			pos := strPos
			for {
				end := bytes.IndexByte(table[pos:], 0)
				if end < 0 {
					if foundType1 {
						return out, nil
					}
					return windowsSerialCandidates{}, errors.New("unterminated SMBIOS string entry")
				}
				strs = append(strs, string(table[pos:pos+end]))
				pos += end + 1
				if pos >= len(table) {
					if foundType1 {
						return out, nil
					}
					return windowsSerialCandidates{}, errors.New("truncated SMBIOS string table terminator")
				}
				if table[pos] == 0 {
					pos++
					break
				}
			}
			nextOffset = pos
		}

		const (
			smbiosTypeSystemInfo = 1
			smbiosTypeEndOfTable = 127
		)
		if structType == smbiosTypeEndOfTable {
			break
		}
		if structType == smbiosTypeSystemInfo && !foundType1 {
			foundType1 = true
			if len(formatted) >= 4 {
				serialIdx := int(formatted[3])
				if serialIdx > 0 && serialIdx <= len(strs) {
					s := strings.TrimSpace(strs[serialIdx-1])
					out.BIOS = s
					out.CSP = s
				}
			}
			if len(formatted) >= 20 {
				u := formatted[4:20]
				if !isAllByte(u, 0x00) && !isAllByte(u, 0xFF) {
					if major > 2 || (major == 2 && minor >= 6) {
						out.UUID = fmt.Sprintf(
							"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
							u[3], u[2], u[1], u[0],
							u[5], u[4],
							u[7], u[6],
							u[8], u[9],
							u[10], u[11], u[12], u[13], u[14], u[15],
						)
					} else {
						out.UUID = fmt.Sprintf(
							"%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
							u[0], u[1], u[2], u[3],
							u[4], u[5],
							u[6], u[7],
							u[8], u[9],
							u[10], u[11], u[12], u[13], u[14], u[15],
						)
					}
				}
			}
		}

		offset = nextOffset
	}

	if !foundType1 {
		return windowsSerialCandidates{}, errors.New("SMBIOS Type 1 (System Information) structure not found")
	}
	return out, nil
}

func validateWindowsSerial(raw string) (string, error) {
	serial := strings.TrimSpace(raw)
	if serial == "" {
		return "", errors.New("the firmware reported no serial")
	}
	for _, r := range serial {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("the firmware serial contains control characters: %q", serial)
		}
	}
	if strings.Trim(serial, "0-") == "" || strings.Trim(strings.ToUpper(serial), "F-") == "" {
		return "", fmt.Errorf("the firmware reported an all-zero or all-F placeholder serial %q", serial)
	}
	for _, placeholder := range windowsSerialPlaceholders {
		if strings.EqualFold(serial, placeholder) {
			return "", fmt.Errorf("the firmware reported the placeholder serial %q", serial)
		}
	}
	return serial, nil
}

func pickWindowsSerialCandidates(biosSerial, cspIdentifying, cspUUID string) (string, error) {
	var firstErr error
	for _, candidate := range []string{biosSerial, cspIdentifying, cspUUID} {
		serial, err := validateWindowsSerial(candidate)
		if err == nil {
			return serial, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return "", firstErr
}

func pickWindowsSerial(raw string) (string, error) {
	var firstErr error
	tagged := false
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		value, ok := strings.CutPrefix(line, "BIOS=")
		if !ok {
			value, ok = strings.CutPrefix(line, "CSP=")
		}
		if !ok {
			value, ok = strings.CutPrefix(line, "UUID=")
		}
		if !ok {
			continue
		}
		tagged = true
		serial, err := validateWindowsSerial(value)
		if err == nil {
			return serial, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if !tagged {
		return "", errors.New("the serial output contained no tagged BIOS, CSP, or UUID line")
	}
	return "", firstErr
}
