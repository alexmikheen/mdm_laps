// Copyright 2026 Aleksandr Mikheenko
// SPDX-License-Identifier: MIT

//go:build windows

package osmgmt

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	netapi32                 = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserAdd           = netapi32.NewProc("NetUserAdd")
	procNetUserGetInfo       = netapi32.NewProc("NetUserGetInfo")
	procNetUserSetInfo       = netapi32.NewProc("NetUserSetInfo")
	procNetLocalGroupAddMbrs = netapi32.NewProc("NetLocalGroupAddMembers")
	procNetAPIBufferFree     = netapi32.NewProc("NetApiBufferFree")

	advapi32       = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUserW = advapi32.NewProc("LogonUserW")

	kernel32                   = windows.NewLazySystemDLL("kernel32.dll")
	procGetSystemFirmwareTable = kernel32.NewProc("GetSystemFirmwareTable")
)

// userInfo1 mirrors USER_INFO_1 (lmaccess.h).
type userInfo1 struct {
	Name        *uint16
	Password    *uint16
	PasswordAge uint32
	Priv        uint32
	HomeDir     *uint16
	Comment     *uint16
	Flags       uint32
	ScriptPath  *uint16
}

// userInfo1003 mirrors USER_INFO_1003 (password-only update).
type userInfo1003 struct {
	Password *uint16
}

// userInfo1007 mirrors USER_INFO_1007 (comment-only update).
type userInfo1007 struct {
	Comment *uint16
}

// userInfo1008 mirrors USER_INFO_1008 (flags-only update).
type userInfo1008 struct {
	Flags uint32
}

// localGroupMembersInfo3 mirrors LOCALGROUP_MEMBERS_INFO_3.
type localGroupMembersInfo3 struct {
	DomainAndName *uint16
}

// NewManager returns a WindowsManager wired to native Win32 NetAPI, Advapi32, Registry, and WMI/SMBIOS calls.
func NewManager() Manager {
	return &WindowsManager{api: realWinAPI{}}
}

type realWinAPI struct{}

func utf16Secret(secret string) ([]uint16, error) {
	buf, err := windows.UTF16FromString(secret)
	if err != nil {
		return nil, errors.New("secret contains an invalid NUL byte")
	}
	return buf, nil
}

func (realWinAPI) LookupUser(username string) (*winUser, error) {
	namePtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return nil, fmt.Errorf("converting username: %w", err)
	}

	// Track the netapi32-allocated buffer via a typed pointer rather than uintptr.
	var buf *byte
	ret, _, _ := procNetUserGetInfo.Call(
		0,
		uintptr(unsafe.Pointer(namePtr)),
		1,
		uintptr(unsafe.Pointer(&buf)),
	)
	runtime.KeepAlive(namePtr)
	if buf != nil {
		defer func() {
			_, _, _ = procNetAPIBufferFree.Call(uintptr(unsafe.Pointer(buf)))
		}()
	}

	switch code := uint32(ret); code {
	case 0:
		if buf == nil {
			return nil, errors.New("NetUserGetInfo returned no data")
		}
		info := (*userInfo1)(unsafe.Pointer(buf))
		return &winUser{
			Flags:   info.Flags,
			Comment: windows.UTF16PtrToString(info.Comment),
		}, nil
	case nerrUserNotFound:
		return nil, nil
	default:
		return nil, fmt.Errorf("NetUserGetInfo(%s): %w", username, windows.Errno(code))
	}
}

func (realWinAPI) CreateUser(username, password, comment string, flags uint32) error {
	namePtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return fmt.Errorf("converting username: %w", err)
	}
	passUTF16, err := utf16Secret(password)
	if err != nil {
		return fmt.Errorf("converting password: %w", err)
	}
	defer clear(passUTF16)

	commentPtr, err := windows.UTF16PtrFromString(comment)
	if err != nil {
		return fmt.Errorf("converting comment: %w", err)
	}

	info := userInfo1{
		Name:     namePtr,
		Password: &passUTF16[0],
		Priv:     userPrivUser,
		Comment:  commentPtr,
		Flags:    flags,
	}
	ret, _, _ := procNetUserAdd.Call(
		0,
		1,
		uintptr(unsafe.Pointer(&info)),
		0,
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(commentPtr)
	runtime.KeepAlive(&info)
	runtime.KeepAlive(passUTF16)

	if code := uint32(ret); code != 0 {
		return windowsAccountError(fmt.Sprintf("NetUserAdd(%s)", username), code, windows.Errno(code), len(password))
	}
	return nil
}

func (realWinAPI) SetUserPassword(username, password string) error {
	namePtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return fmt.Errorf("converting username: %w", err)
	}
	passUTF16, err := utf16Secret(password)
	if err != nil {
		return fmt.Errorf("converting password: %w", err)
	}
	defer clear(passUTF16)

	info := userInfo1003{Password: &passUTF16[0]}
	ret, _, _ := procNetUserSetInfo.Call(
		0,
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(userInfoPasswordOnly),
		uintptr(unsafe.Pointer(&info)),
		0,
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(&info)
	runtime.KeepAlive(passUTF16)

	if code := uint32(ret); code != 0 {
		return windowsAccountError(fmt.Sprintf("NetUserSetInfo(%s, level 1003)", username), code, windows.Errno(code), len(password))
	}
	return nil
}

func (realWinAPI) SetUserComment(username, comment string) error {
	namePtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return fmt.Errorf("converting username: %w", err)
	}
	commentPtr, err := windows.UTF16PtrFromString(comment)
	if err != nil {
		return fmt.Errorf("converting comment: %w", err)
	}

	info := userInfo1007{Comment: commentPtr}
	ret, _, _ := procNetUserSetInfo.Call(
		0,
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(userInfoCommentOnly),
		uintptr(unsafe.Pointer(&info)),
		0,
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(commentPtr)
	runtime.KeepAlive(&info)

	if code := uint32(ret); code != 0 {
		return fmt.Errorf("NetUserSetInfo(%s, level 1007): %w", username, windows.Errno(code))
	}
	return nil
}

func (realWinAPI) SetUserFlags(username string, flags uint32) error {
	namePtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return fmt.Errorf("converting username: %w", err)
	}

	info := userInfo1008{Flags: flags}
	ret, _, _ := procNetUserSetInfo.Call(
		0,
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(userInfoFlagsOnly),
		uintptr(unsafe.Pointer(&info)),
		0,
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(&info)

	if code := uint32(ret); code != 0 {
		return fmt.Errorf("NetUserSetInfo(%s, level 1008): %w", username, windows.Errno(code))
	}
	return nil
}

func administratorsGroupName() (string, error) {
	sid, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return "", fmt.Errorf("building Administrators SID: %w", err)
	}
	account, _, _, err := sid.LookupAccount("")
	if err != nil {
		return "", fmt.Errorf("resolving Administrators group name: %w", err)
	}
	return account, nil
}

func netLocalGroupAddMember(groupName, username string) (uint32, error) {
	groupPtr, err := windows.UTF16PtrFromString(groupName)
	if err != nil {
		return 0, fmt.Errorf("converting group name: %w", err)
	}
	memberPtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return 0, fmt.Errorf("converting member name: %w", err)
	}

	member := localGroupMembersInfo3{DomainAndName: memberPtr}
	ret, _, _ := procNetLocalGroupAddMbrs.Call(
		0,
		uintptr(unsafe.Pointer(groupPtr)),
		3,
		uintptr(unsafe.Pointer(&member)),
		1,
	)
	runtime.KeepAlive(groupPtr)
	runtime.KeepAlive(memberPtr)
	runtime.KeepAlive(&member)

	code := uint32(ret)
	if code == 0 {
		return 0, nil
	}
	return code, windows.Errno(code)
}

func (realWinAPI) AddUserToAdministrators(username string) error {
	return addUserToAdministratorsWith(username, administratorsGroupName, netLocalGroupAddMember)
}

func (realWinAPI) LogonUser(username, password string) (bool, error) {
	userPtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return false, fmt.Errorf("converting username: %w", err)
	}
	domainPtr, err := windows.UTF16PtrFromString(".")
	if err != nil {
		return false, fmt.Errorf("converting local domain: %w", err)
	}
	passUTF16, err := utf16Secret(password)
	if err != nil {
		return false, fmt.Errorf("converting password: %w", err)
	}
	defer clear(passUTF16)

	return verifyLogonWithFallback(func(logonType uint32) (bool, uint32, error) {
		var token windows.Handle
		r1, _, callErr := procLogonUserW.Call(
			uintptr(unsafe.Pointer(userPtr)),
			uintptr(unsafe.Pointer(domainPtr)),
			uintptr(unsafe.Pointer(&passUTF16[0])),
			uintptr(logonType),
			uintptr(logon32ProviderDefault),
			uintptr(unsafe.Pointer(&token)),
		)
		runtime.KeepAlive(userPtr)
		runtime.KeepAlive(domainPtr)
		runtime.KeepAlive(passUTF16)
		runtime.KeepAlive(&token)

		if token != 0 && token != windows.InvalidHandle {
			_ = windows.CloseHandle(token)
		}
		if r1 != 0 {
			return true, 0, nil
		}

		var code uint32
		var errno syscall.Errno
		if errors.As(callErr, &errno) {
			code = uint32(errno)
		}
		return false, code, callErr
	})
}

func (realWinAPI) HideFromSignInScreen(username string) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, logonUIHiddenAccountsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("opening UserList registry key: %w", err)
	}
	defer key.Close()

	if err := key.SetDWordValue(username, 0); err != nil {
		return fmt.Errorf("hiding %s from the sign-in screen: %w", username, err)
	}
	return nil
}

func (realWinAPI) ReadSerialCandidates() (biosSerial, cspIdentifying, cspUUID string, err error) {
	return resolveSerialCandidates(readWMISerialCandidates, readSMBIOSSerialCandidates)
}

func readWMISerialCandidates() (windowsSerialCandidates, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	if err := ole.CoInitializeEx(0, ole.COINIT_MULTITHREADED); err != nil {
		oleErr, ok := errors.AsType[*ole.OleError](err)
		if !ok {
			return windowsSerialCandidates{}, fmt.Errorf("CoInitializeEx: %w", err)
		}
		switch uint32(oleErr.Code()) {
		case uint32(windows.S_FALSE):
			defer ole.CoUninitialize()
		case uint32(windows.RPC_E_CHANGED_MODE):
			// COM already initialized with a different apartment model. Query without uninitializing.
		default:
			return windowsSerialCandidates{}, fmt.Errorf("CoInitializeEx: %w", err)
		}
	} else {
		defer ole.CoUninitialize()
	}

	unknown, err := oleutil.CreateObject("WbemScripting.SWbemLocator")
	if err != nil {
		return windowsSerialCandidates{}, fmt.Errorf("create SWbemLocator: %w", err)
	}
	if unknown == nil {
		return windowsSerialCandidates{}, errors.New("create SWbemLocator returned nil IUnknown")
	}
	defer unknown.Release()

	locator, err := unknown.QueryInterface(ole.IID_IDispatch)
	if err != nil {
		return windowsSerialCandidates{}, fmt.Errorf("query SWbemLocator IDispatch: %w", err)
	}
	if locator == nil {
		return windowsSerialCandidates{}, errors.New("SWbemLocator QueryInterface returned nil IDispatch")
	}
	defer locator.Release()

	serviceRaw, err := oleutil.CallMethod(locator, "ConnectServer", ".", `ROOT\CIMV2`)
	if serviceRaw != nil {
		defer func() { _ = serviceRaw.Clear() }()
	}
	if err != nil {
		return windowsSerialCandidates{}, fmt.Errorf("connect to WMI ROOT\\CIMV2: %w", err)
	}
	if serviceRaw == nil {
		return windowsSerialCandidates{}, errors.New("WMI ConnectServer returned nil variant")
	}
	service := serviceRaw.ToIDispatch()
	if service == nil {
		return windowsSerialCandidates{}, errors.New("WMI ConnectServer returned nil IDispatch")
	}

	var out windowsSerialCandidates
	biosProps, biosErr := wmiQueryFirstRow(service, "SELECT SerialNumber FROM Win32_BIOS", "SerialNumber")
	if biosErr == nil {
		out.BIOS = biosProps["SerialNumber"]
	}

	cspProps, cspErr := wmiQueryFirstRow(service, "SELECT IdentifyingNumber, UUID FROM Win32_ComputerSystemProduct", "IdentifyingNumber", "UUID")
	if cspErr == nil {
		out.CSP = cspProps["IdentifyingNumber"]
		out.UUID = cspProps["UUID"]
	}

	if biosErr != nil && cspErr != nil {
		return windowsSerialCandidates{}, fmt.Errorf("Win32_BIOS (%v); Win32_ComputerSystemProduct (%w)", biosErr, cspErr)
	}
	return out, nil
}

func wmiQueryFirstRow(service *ole.IDispatch, query string, props ...string) (map[string]string, error) {
	resultRaw, err := oleutil.CallMethod(service, "ExecQuery", query)
	if resultRaw != nil {
		defer func() { _ = resultRaw.Clear() }()
	}
	if err != nil {
		return nil, fmt.Errorf("ExecQuery(%q): %w", query, err)
	}
	if resultRaw == nil {
		return nil, fmt.Errorf("ExecQuery(%q) returned nil variant", query)
	}
	result := resultRaw.ToIDispatch()
	if result == nil {
		return nil, fmt.Errorf("ExecQuery(%q) returned nil IDispatch", query)
	}

	itemRaw, err := oleutil.CallMethod(result, "ItemIndex", 0)
	if itemRaw != nil {
		defer func() { _ = itemRaw.Clear() }()
	}
	if err != nil {
		return nil, fmt.Errorf("ItemIndex(0) for %q: %w", query, err)
	}
	if itemRaw == nil {
		return nil, fmt.Errorf("ItemIndex(0) for %q returned nil variant", query)
	}
	item := itemRaw.ToIDispatch()
	if item == nil {
		return nil, fmt.Errorf("ItemIndex(0) for %q returned nil IDispatch", query)
	}

	values := make(map[string]string, len(props))
	for _, prop := range props {
		v, propErr := oleutil.GetProperty(item, prop)
		if v != nil {
			if propErr == nil && v.VT == ole.VT_BSTR {
				values[prop] = strings.TrimSpace(v.ToString())
			}
			_ = v.Clear()
		}
	}
	return values, nil
}

func readSMBIOSSerialCandidates() (windowsSerialCandidates, error) {
	raw, err := getRawSMBIOSTable()
	if err != nil {
		return windowsSerialCandidates{}, err
	}
	return parseRawSMBIOS(raw)
}

func getRawSMBIOSTable() ([]byte, error) {
	r1, _, callErr := procGetSystemFirmwareTable.Call(
		uintptr(firmwareTableProviderSigRSMB),
		0,
		0,
		0,
	)
	if r1 == 0 {
		return nil, fmt.Errorf("GetSystemFirmwareTable(RSMB) size query: %w", callErr)
	}
	if r1 < rawSMBIOSDataHeaderSize || r1 > 1<<20 {
		return nil, fmt.Errorf("GetSystemFirmwareTable(RSMB) reported invalid table size %d", r1)
	}

	buf := make([]byte, r1)
	r2, _, callErr := procGetSystemFirmwareTable.Call(
		uintptr(firmwareTableProviderSigRSMB),
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	runtime.KeepAlive(buf)

	if r2 == 0 {
		return nil, fmt.Errorf("GetSystemFirmwareTable(RSMB) read: %w", callErr)
	}
	if r2 > uintptr(len(buf)) {
		return nil, fmt.Errorf("GetSystemFirmwareTable(RSMB) needed %d bytes, buffer had %d", r2, len(buf))
	}
	return buf[:r2], nil
}
