//go:build windows

package securefile

import (
	"bytes"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

const dpapiPrefix = "NOTDEV-DPAPI-V1\n"

type dataBlob struct {
	size uint32
	data *byte
}

var (
	crypt32DLL         = syscall.NewLazyDLL("crypt32.dll")
	cryptProtectData   = crypt32DLL.NewProc("CryptProtectData")
	cryptUnprotectData = crypt32DLL.NewProc("CryptUnprotectData")
	kernel32DLL        = syscall.NewLazyDLL("kernel32.dll")
	localFree          = kernel32DLL.NewProc("LocalFree")
)

func protectData(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return []byte(dpapiPrefix), nil
	}
	input := dataBlob{size: uint32(len(plain)), data: &plain[0]}
	var output dataBlob
	// CRYPTPROTECT_UI_FORBIDDEN; omit LOCAL_MACHINE so only this Windows
	// user's profile can decrypt the stored Firefox account tokens.
	ok, _, callErr := cryptProtectData.Call(
		uintptr(unsafe.Pointer(&input)),
		0,
		0,
		0,
		0,
		1,
		uintptr(unsafe.Pointer(&output)),
	)
	runtime.KeepAlive(plain)
	if ok == 0 {
		return nil, fmt.Errorf("CryptProtectData failed: %w", callErr)
	}
	defer localFree.Call(uintptr(unsafe.Pointer(output.data)))
	ciphertext := unsafe.Slice(output.data, int(output.size))
	encoded := make([]byte, 0, len(dpapiPrefix)+len(ciphertext))
	encoded = append(encoded, dpapiPrefix...)
	encoded = append(encoded, ciphertext...)
	return encoded, nil
}

func unprotectData(encoded []byte) ([]byte, bool, error) {
	prefix := []byte(dpapiPrefix)
	if !bytes.HasPrefix(encoded, prefix) {
		return encoded, false, nil
	}
	ciphertext := encoded[len(prefix):]
	if len(ciphertext) == 0 {
		return []byte{}, true, nil
	}
	input := dataBlob{size: uint32(len(ciphertext)), data: &ciphertext[0]}
	var output dataBlob
	var description *uint16
	ok, _, callErr := cryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&input)),
		uintptr(unsafe.Pointer(&description)),
		0,
		0,
		0,
		1,
		uintptr(unsafe.Pointer(&output)),
	)
	runtime.KeepAlive(ciphertext)
	if ok == 0 {
		return nil, true, fmt.Errorf("CryptUnprotectData failed: %w", callErr)
	}
	if description != nil {
		defer localFree.Call(uintptr(unsafe.Pointer(description)))
	}
	defer localFree.Call(uintptr(unsafe.Pointer(output.data)))
	plain := append([]byte(nil), unsafe.Slice(output.data, int(output.size))...)
	return plain, true, nil
}
