//go:build windows

package main

import (
	"errors"
	"eunora.local/pc-auth/internal/protocol"
	"syscall"
	"unsafe"
)

func openWebsite() error {
	shell := syscall.NewLazyDLL("shell32.dll").NewProc("ShellExecuteW")
	verb, _ := syscall.UTF16PtrFromString("open")
	target, _ := syscall.UTF16PtrFromString(protocol.AdminOrigin)
	result, _, _ := shell.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(target)), 0, 0, 1)
	if result <= 32 {
		return errors.New("브라우저를 열 수 없습니다. 관리자 홈페이지를 직접 열어 주세요")
	}
	return nil
}
func fatalMessage(message string) {
	box := syscall.NewLazyDLL("user32.dll").NewProc("MessageBoxW")
	text, _ := syscall.UTF16PtrFromString(message)
	title, _ := syscall.UTF16PtrFromString("EUNORA PC 인증")
	_, _, _ = box.Call(0, uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(title)), 0x10)
}
