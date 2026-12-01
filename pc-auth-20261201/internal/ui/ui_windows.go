//go:build windows

package ui

import (
	"fmt"
	"runtime"
	"strings"
	"syscall"
	utf16encoding "unicode/utf16"
	"unsafe"
)

var (
	user32              = syscall.NewLazyDLL("user32.dll")
	gdi32               = syscall.NewLazyDLL("gdi32.dll")
	kernel32            = syscall.NewLazyDLL("kernel32.dll")
	comdlg32            = syscall.NewLazyDLL("comdlg32.dll")
	registerClass       = user32.NewProc("RegisterClassExW")
	createWindow        = user32.NewProc("CreateWindowExW")
	defaultWindowProc   = user32.NewProc("DefWindowProcW")
	destroyWindow       = user32.NewProc("DestroyWindow")
	showWindow          = user32.NewProc("ShowWindow")
	updateWindow        = user32.NewProc("UpdateWindow")
	getMessage          = user32.NewProc("GetMessageW")
	translateMessage    = user32.NewProc("TranslateMessage")
	dispatchMessage     = user32.NewProc("DispatchMessageW")
	isDialogMessage     = user32.NewProc("IsDialogMessageW")
	postQuitMessage     = user32.NewProc("PostQuitMessage")
	postMessage         = user32.NewProc("PostMessageW")
	sendMessage         = user32.NewProc("SendMessageW")
	setWindowText       = user32.NewProc("SetWindowTextW")
	enableWindow        = user32.NewProc("EnableWindow")
	getSystemMetrics    = user32.NewProc("GetSystemMetrics")
	getSystemColorBrush = user32.NewProc("GetSysColorBrush")
	loadCursor          = user32.NewProc("LoadCursorW")
	adjustWindowRect    = user32.NewProc("AdjustWindowRectEx")
	setTimer            = user32.NewProc("SetTimer")
	killTimer           = user32.NewProc("KillTimer")
	getDPI              = user32.NewProc("GetDpiForSystem")
	setDPIContext       = user32.NewProc("SetProcessDpiAwarenessContext")
	createFont          = gdi32.NewProc("CreateFontW")
	deleteObject        = gdi32.NewProc("DeleteObject")
	setTextColor        = gdi32.NewProc("SetTextColor")
	setBackgroundMode   = gdi32.NewProc("SetBkMode")
	getModule           = kernel32.NewProc("GetModuleHandleW")
	getSaveFileName     = comdlg32.NewProc("GetSaveFileNameW")
	commonDialogError   = comdlg32.NewProc("CommDlgExtendedError")
)

const (
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmCtlColorStatic = 0x0138
	wmSetFont        = 0x0030
	wmActionComplete = 0x8001
	idCreate         = 101
	idExport         = 102
	idStart          = 103
	idStop           = 104
	idWebsite        = 105
	idExit           = 106
	windowStyle      = 0x00C00000 | 0x00080000 | 0x00020000 // Caption, system menu, minimize.
)

type windowClass struct {
	Size        uint32
	Style       uint32
	WindowProc  uintptr
	ClassExtra  int32
	WindowExtra int32
	Instance    uintptr
	Icon        uintptr
	Cursor      uintptr
	Background  uintptr
	MenuName    *uint16
	ClassName   *uint16
	SmallIcon   uintptr
}

type point struct{ X, Y int32 }
type rect struct{ Left, Top, Right, Bottom int32 }
type message struct {
	Window  uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Point   point
	Private uint32
}

type openFileName struct {
	Size             uint32
	Owner            uintptr
	Instance         uintptr
	Filter           *uint16
	CustomFilter     *uint16
	MaxCustomFilter  uint32
	FilterIndex      uint32
	File             *uint16
	MaxFile          uint32
	FileTitle        *uint16
	MaxFileTitle     uint32
	InitialDir       *uint16
	Title            *uint16
	Flags            uint32
	FileOffset       uint16
	FileExtension    uint16
	DefaultExtension *uint16
	CustomData       uintptr
	Hook             uintptr
	TemplateName     *uint16
	Reserved         unsafe.Pointer
	ReservedDWORD    uint32
	FlagsEx          uint32
}

type actionResult struct {
	text string
	err  error
}

type appWindow struct {
	actions Actions
	hwnd    uintptr
	status  uintptr
	result  uintptr
	buttons []uintptr
	fonts   []uintptr
	dpi     int
	busy    bool
	results chan actionResult
	uiError error
}

// Run owns the application's main window and message loop. It must be called
// once. No startup item or background service is installed by the UI.
func Run(actions Actions) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if setDPIContext.Find() == nil {
		setDPIContext.Call(^uintptr(3)) // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2.
	}
	dpi := uintptr(96)
	if getDPI.Find() == nil {
		if n, _, _ := getDPI.Call(); n != 0 {
			dpi = n
		}
	}
	w := &appWindow{actions: actions, dpi: int(dpi), results: make(chan actionResult, 1)}
	instance, _, err := getModule.Call(0)
	if instance == 0 {
		return fmt.Errorf("Windows 모듈을 열 수 없습니다: %w", err)
	}
	className := utf16("EUNORA.AdminPcAuth.Window.v1")
	cursor, _, _ := loadCursor.Call(0, 32512)  // IDC_ARROW.
	brush, _, _ := getSystemColorBrush.Call(5) // COLOR_WINDOW, system-owned.
	proc := syscall.NewCallback(w.windowProc)
	cls := windowClass{Size: uint32(unsafe.Sizeof(windowClass{})), Instance: instance,
		WindowProc: proc, Cursor: cursor, Background: brush, ClassName: &className[0]}
	atom, _, err := registerClass.Call(uintptr(unsafe.Pointer(&cls)))
	if atom == 0 {
		return fmt.Errorf("인증 창을 준비할 수 없습니다: %w", err)
	}
	client := rect{Right: int32(w.scale(700)), Bottom: int32(w.scale(475))}
	adjustWindowRect.Call(uintptr(unsafe.Pointer(&client)), windowStyle, 0, 0x00010000)
	width, height := int(client.Right-client.Left), int(client.Bottom-client.Top)
	screenX, _, _ := getSystemMetrics.Call(0)
	screenY, _, _ := getSystemMetrics.Call(1)
	title := utf16("EUNORA PC 인증")
	hwnd, _, err := createWindow.Call(0x00010000, uintptr(unsafe.Pointer(&className[0])),
		uintptr(unsafe.Pointer(&title[0])), windowStyle, uintptr(max(0, (int(screenX)-width)/2)),
		uintptr(max(0, (int(screenY)-height)/2)), uintptr(width), uintptr(height), 0, 0, instance, 0)
	runtime.KeepAlive(className)
	runtime.KeepAlive(title)
	if hwnd == 0 {
		return fmt.Errorf("인증 창을 열 수 없습니다: %w", err)
	}
	w.hwnd = hwnd
	if err := w.createControls(instance); err != nil {
		destroyWindow.Call(hwnd)
		return err
	}
	w.refreshStatus()
	setTimer.Call(hwnd, 1, 1000, 0)
	showWindow.Call(hwnd, 5)
	updateWindow.Call(hwnd)
	var msg message
	for {
		ret, _, err := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) == -1 {
			return fmt.Errorf("Windows 메시지 오류: %w", err)
		}
		if ret == 0 {
			break
		}
		if handled, _, _ := isDialogMessage.Call(hwnd, uintptr(unsafe.Pointer(&msg))); handled == 0 {
			translateMessage.Call(uintptr(unsafe.Pointer(&msg)))
			dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
		}
	}
	runtime.KeepAlive(w)
	return w.uiError
}

func (w *appWindow) scale(n int) int { return n * w.dpi / 96 }

func (w *appWindow) createControls(instance uintptr) error {
	font, err := w.font(14, 400)
	if err != nil {
		return err
	}
	headerFont, err := w.font(27, 600)
	if err != nil {
		return err
	}
	smallFont, err := w.font(12, 400)
	if err != nil {
		return err
	}
	if _, err := w.control("STATIC", "EUNORA  /  PC 인증", 28, 24, 640, 44, 0, 0, headerFont, instance); err != nil {
		return err
	}
	if _, err := w.control("STATIC", "TPM에 보관한 PC 키로 관리자 인증 요청에 서명합니다.", 30, 80, 640, 28, 0, 0, font, instance); err != nil {
		return err
	}
	status, err := w.control("STATIC", "PC 키 상태를 확인하고 있습니다.", 30, 122, 640, 64, 0, 0, font, instance)
	if err != nil {
		return err
	}
	w.status = status
	buttons := []struct {
		title    string
		id, x, y int
	}{
		{"PC 키 만들기", idCreate, 30, 202}, {"등록 파일 저장", idExport, 358, 202},
		{"인증 시작", idStart, 30, 249}, {"인증 중지", idStop, 358, 249},
		{"관리자 홈페이지", idWebsite, 30, 296}, {"종료", idExit, 358, 296},
	}
	for _, b := range buttons {
		hwnd, err := w.control("BUTTON", b.title, b.x, b.y, 310, 36, 0x00010000, b.id, font, instance)
		if err != nil {
			return err
		}
		w.buttons = append(w.buttons, hwnd)
	}
	// A selectable, scrollable result field keeps long TPM errors and saved
	// registration paths readable without expanding the window.
	resultStyle := uint32(0x0004 | 0x0040 | 0x0800 | 0x00200000 | 0x00010000 | 0x00800000)
	result, err := w.control("EDIT", "서버 등록: 아직 연결하지 않음\r\n처음 사용하는 PC에서는 ‘PC 키 만들기’를 눌러 주세요.", 30, 354, 640, 76, resultStyle, 0, font, instance)
	if err != nil {
		return err
	}
	w.result = result
	_, err = w.control("STATIC", "인증을 사용하는 동안 이 프로그램을 켜 두세요.", 30, 442, 640, 22, 0, 0, smallFont, instance)
	return err
}

func (w *appWindow) font(size, weight int) (uintptr, error) {
	face := utf16("맑은 고딕")
	height := -w.scale(size * 96 / 72)
	handle, _, err := createFont.Call(uintptr(height), 0, 0, 0, uintptr(weight), 0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(&face[0])))
	runtime.KeepAlive(face)
	if handle == 0 {
		return 0, fmt.Errorf("화면 글꼴을 준비할 수 없습니다: %w", err)
	}
	w.fonts = append(w.fonts, handle)
	return handle, nil
}

func (w *appWindow) control(class, text string, x, y, width, height int, style uint32, id int, font, instance uintptr) (uintptr, error) {
	cls, txt := utf16(class), utf16(text)
	hwnd, _, err := createWindow.Call(0, uintptr(unsafe.Pointer(&cls[0])), uintptr(unsafe.Pointer(&txt[0])),
		uintptr(uint32(0x40000000|0x10000000)|style), uintptr(w.scale(x)), uintptr(w.scale(y)),
		uintptr(w.scale(width)), uintptr(w.scale(height)), w.hwnd, uintptr(id), instance, 0)
	runtime.KeepAlive(cls)
	runtime.KeepAlive(txt)
	if hwnd == 0 {
		return 0, fmt.Errorf("화면 구성 요소를 만들 수 없습니다: %w", err)
	}
	sendMessage.Call(hwnd, wmSetFont, font, 1)
	return hwnd, nil
}

func (w *appWindow) windowProc(hwnd, msg, wp, lp uintptr) uintptr {
	switch msg {
	case wmCommand:
		if wp>>16 != 0 || w.busy {
			return 0
		}
		switch int(wp & 0xffff) {
		case idCreate:
			w.launch(w.actions.Initialize)
		case idExport:
			path, err := savePath(hwnd)
			if err != nil {
				w.setText(w.result, err.Error())
				return 0
			}
			if path != "" {
				w.launch(func() (string, error) {
					if w.actions.Export == nil {
						return "", fmt.Errorf("등록 파일 저장 기능이 준비되지 않았습니다")
					}
					return w.actions.Export(path)
				})
			}
		case idStart:
			w.launch(w.actions.Start)
		case idStop:
			w.launch(w.actions.Stop)
		case idWebsite:
			w.launch(func() (string, error) {
				if w.actions.OpenWebsite == nil {
					return "", fmt.Errorf("홈페이지 연결이 준비되지 않았습니다")
				}
				if err := w.actions.OpenWebsite(); err != nil {
					return "", err
				}
				return "관리자 홈페이지를 열었습니다.", nil
			})
		case idExit:
			postMessage.Call(hwnd, wmClose, 0, 0)
		}
		return 0
	case wmActionComplete:
		select {
		case result := <-w.results:
			w.busy = false
			for _, button := range w.buttons {
				enableWindow.Call(button, 1)
			}
			if result.err != nil {
				w.setText(w.result, "처리하지 못했습니다.\r\n"+result.err.Error())
			} else {
				w.setText(w.result, result.text)
			}
			w.refreshStatus()
		default:
		}
		return 0
	case wmTimer:
		if !w.busy {
			w.refreshStatus()
		}
		return 0
	case wmCtlColorStatic:
		setTextColor.Call(wp, 0x002B2520)
		setBackgroundMode.Call(wp, 1) // TRANSPARENT.
		brush, _, _ := getSystemColorBrush.Call(5)
		return brush
	case wmClose:
		if w.busy {
			w.setText(w.result, "진행 중인 작업이 끝난 뒤 종료해 주세요.")
			return 0
		}
		destroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		killTimer.Call(hwnd, 1)
		for _, font := range w.fonts {
			deleteObject.Call(font)
		}
		w.fonts = nil
		postQuitMessage.Call(0)
		return 0
	}
	r, _, _ := defaultWindowProc.Call(hwnd, msg, wp, lp)
	return r
}

func (w *appWindow) launch(action func() (string, error)) {
	if action == nil {
		w.setText(w.result, "이 기능이 준비되지 않았습니다.")
		return
	}
	w.busy = true
	for _, button := range w.buttons {
		enableWindow.Call(button, 0)
	}
	w.setText(w.result, "처리 중입니다…")
	go func() {
		text, err := action()
		w.results <- actionResult{text: text, err: err}
		postMessage.Call(w.hwnd, wmActionComplete, 0, 0)
	}()
}

func (w *appWindow) refreshStatus() {
	if w.actions.Status != nil {
		w.setText(w.status, w.actions.Status())
	}
}

func (w *appWindow) setText(hwnd uintptr, text string) {
	if hwnd == 0 {
		return
	}
	text = strings.ReplaceAll(text, "\x00", "")
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\n", "\r\n")
	if len([]rune(text)) > 900 {
		text = string([]rune(text)[:900]) + "…"
	}
	buf := utf16(text)
	setWindowText.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])))
	runtime.KeepAlive(buf)
}

func savePath(hwnd uintptr) (string, error) {
	buffer := make([]uint16, 4096)
	copy(buffer, utf16("EUNORA-PC-registration.json"))
	filter := utf16encoding.Encode([]rune("JSON 등록 파일 (*.json)\x00*.json\x00\x00"))
	title, extension := utf16("공개 PC 등록 파일 저장"), utf16("json")
	ofn := openFileName{Size: uint32(unsafe.Sizeof(openFileName{})), Owner: hwnd,
		Filter: &filter[0], FilterIndex: 1, File: &buffer[0], MaxFile: uint32(len(buffer)),
		Title: &title[0], DefaultExtension: &extension[0],
		Flags: 0x00000002 | 0x00000008 | 0x00000800 | 0x00080000 | 0x02000000}
	r, _, _ := getSaveFileName.Call(uintptr(unsafe.Pointer(&ofn)))
	runtime.KeepAlive(buffer)
	runtime.KeepAlive(filter)
	runtime.KeepAlive(title)
	runtime.KeepAlive(extension)
	if r == 0 {
		code, _, _ := commonDialogError.Call()
		if code != 0 {
			return "", fmt.Errorf("저장 위치를 선택할 수 없습니다 (0x%x)", code)
		}
		return "", nil
	}
	return syscall.UTF16ToString(buffer), nil
}

func utf16(s string) []uint16 { return syscall.StringToUTF16(s) }
