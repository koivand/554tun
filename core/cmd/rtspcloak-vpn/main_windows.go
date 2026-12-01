//go:build windows

// rtspcloak-vpn — нативный Windows-клиент с окном и кнопкой "Connect".
// Заворачивает ВЕСЬ трафик компьютера в туннель (через tun2socks + Wintun),
// SOCKS поднимается внутри процесса и наружу не виден.
//
// Рядом с exe должны лежать: tun2socks.exe и wintun.dll.
// Требуются права администратора (внешний манифест их запрашивает).
package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/rtspcloak/cloak"
)

// ───── Win32 ─────
var (
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")

	pRegisterClassEx = user32.NewProc("RegisterClassExW")
	pCreateWindowEx  = user32.NewProc("CreateWindowExW")
	pDefWindowProc   = user32.NewProc("DefWindowProcW")
	pGetMessage      = user32.NewProc("GetMessageW")
	pTranslateMsg    = user32.NewProc("TranslateMessage")
	pDispatchMsg     = user32.NewProc("DispatchMessageW")
	pPostQuitMsg     = user32.NewProc("PostQuitMessage")
	pSendMessage     = user32.NewProc("SendMessageW")
	pSetWindowText   = user32.NewProc("SetWindowTextW")
	pGetWindowText   = user32.NewProc("GetWindowTextW")
	pGetWindowTextLn = user32.NewProc("GetWindowTextLengthW")
	pShowWindow      = user32.NewProc("ShowWindow")
	pUpdateWindow    = user32.NewProc("UpdateWindow")
	pMessageBox      = user32.NewProc("MessageBoxW")
	pGetModuleHandle = kernel32.NewProc("GetModuleHandleW")
	pGetStockObject  = gdi32.NewProc("GetStockObject")
	pIsUserAnAdmin   = shell32.NewProc("IsUserAnAdmin")
)

const (
	wsOverlapped    = 0x00000000
	wsCaption       = 0x00C00000
	wsSysMenu       = 0x00080000
	wsMinimizeBox   = 0x00020000
	wsVisible       = 0x10000000
	wsChild         = 0x40000000
	wsTabStop       = 0x00010000
	wsBorder        = 0x00800000
	esPassword      = 0x0020
	esAutoHScroll   = 0x0080
	bsDefPushButton = 0x0001
	bsCheckBox      = 0x0002
	bsAutoCheckBox  = 0x0003
	wmDestroy       = 0x0002
	wmCommand       = 0x0111
	wmSetFont       = 0x0030
	bmGetCheck      = 0x00F0
	bmSetCheck      = 0x00F1
	swShow          = 5
	defaultGUIFont  = 17
	mbIconError     = 0x10
	mbIconInfo      = 0x40
)

type wndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     syscall.Handle
	hIcon         syscall.Handle
	hCursor       syscall.Handle
	hbrBackground syscall.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       syscall.Handle
}
type point struct{ x, y int32 }
type msgT struct {
	hwnd    syscall.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

func u16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

const (
	idServer = 101
	idPsk    = 102
	idCipher = 103
	idShape  = 104
	idBtn    = 105
	idStatus = 106
)

var (
	hMain, hServer, hPsk, hCipher, hShape, hBtn, hStatus syscall.Handle
	guiFont                                              uintptr

	connected bool
	client    *cloak.Client
	t2s       *exec.Cmd
	curServer string
	mu        sync.Mutex
)

type vpnCfg struct {
	Server, PSK, Cipher string
	Shape               bool
}

func cfgPath() string {
	d, _ := os.UserConfigDir()
	dir := filepath.Join(d, "rtspcloak")
	os.MkdirAll(dir, 0700)
	return filepath.Join(dir, "vpn.json")
}
func loadCfg() vpnCfg {
	c := vpnCfg{Cipher: "aes-256-gcm", Shape: true}
	if b, err := os.ReadFile(cfgPath()); err == nil {
		json.Unmarshal(b, &c)
	}
	return c
}
func saveCfg(c vpnCfg) { b, _ := json.MarshalIndent(c, "", "  "); os.WriteFile(cfgPath(), b, 0600) }

func getText(h syscall.Handle) string {
	n, _, _ := pGetWindowTextLn.Call(uintptr(h))
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n+1)
	pGetWindowText.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(n+1))
	return syscall.UTF16ToString(buf)
}
func setText(h syscall.Handle, s string) { pSetWindowText.Call(uintptr(h), uintptr(unsafe.Pointer(u16(s)))) }
func isChecked(h syscall.Handle) bool {
	r, _, _ := pSendMessage.Call(uintptr(h), bmGetCheck, 0, 0)
	return r == 1
}
func setCheck(h syscall.Handle, v bool) {
	var p uintptr
	if v {
		p = 1
	}
	pSendMessage.Call(uintptr(h), bmSetCheck, p, 0)
}

func msgBox(title, text string, icon uintptr) {
	pMessageBox.Call(0, uintptr(unsafe.Pointer(u16(text))), uintptr(unsafe.Pointer(u16(title))), icon)
}

func newControl(class string, style uintptr, x, y, w, h int, id uintptr) syscall.Handle {
	hinst, _, _ := pGetModuleHandle.Call(0)
	r, _, _ := pCreateWindowEx.Call(0,
		uintptr(unsafe.Pointer(u16(class))), 0,
		style, uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		uintptr(hMain), id, hinst, 0)
	hc := syscall.Handle(r)
	pSendMessage.Call(uintptr(hc), wmSetFont, guiFont, 1)
	return hc
}

func buildUI() {
	guiFont, _, _ = pGetStockObject.Call(defaultGUIFont)
	mk := func(class string, style uintptr, x, y, w, h int, id uintptr, text string) syscall.Handle {
		hc := newControl(class, style, x, y, w, h, id)
		if text != "" {
			setText(hc, text)
		}
		return hc
	}
	y := 16
	mk("STATIC", wsChild|wsVisible, 20, y, 300, 18, 0, "Server (IP:port)")
	hServer = mk("EDIT", wsChild|wsVisible|wsBorder|wsTabStop|esAutoHScroll, 20, y+20, 320, 26, idServer, "")
	y += 58
	mk("STATIC", wsChild|wsVisible, 20, y, 300, 18, 0, "PSK (secret)")
	hPsk = mk("EDIT", wsChild|wsVisible|wsBorder|wsTabStop|esPassword|esAutoHScroll, 20, y+20, 320, 26, idPsk, "")
	y += 58
	mk("STATIC", wsChild|wsVisible, 20, y, 300, 18, 0, "Cipher (aes-256-gcm / aes-128-gcm)")
	hCipher = mk("EDIT", wsChild|wsVisible|wsBorder|wsTabStop|esAutoHScroll, 20, y+20, 320, 26, idCipher, "aes-256-gcm")
	y += 58
	hShape = mk("BUTTON", wsChild|wsVisible|wsTabStop|bsAutoCheckBox, 20, y, 320, 22, idShape, "Camera shaping (match server)")
	y += 36
	hBtn = mk("BUTTON", wsChild|wsVisible|wsTabStop|bsDefPushButton, 50, y, 260, 48, idBtn, "Connect")
	y += 64
	hStatus = mk("STATIC", wsChild|wsVisible, 20, y, 320, 40, idStatus, "Disconnected")

	c := loadCfg()
	setText(hServer, c.Server)
	setText(hPsk, c.PSK)
	if c.Cipher != "" {
		setText(hCipher, c.Cipher)
	}
	setCheck(hShape, c.Shape)
}

func onToggle() {
	mu.Lock()
	defer mu.Unlock()
	if connected {
		teardown()
		connected = false
		setText(hBtn, "Connect")
		setText(hStatus, "Disconnected")
		return
	}
	server := strings.TrimSpace(getText(hServer))
	psk := getText(hPsk)
	cipher := strings.TrimSpace(getText(hCipher))
	shape := isChecked(hShape)
	if cipher == "" {
		cipher = "aes-256-gcm"
	}
	if server == "" || psk == "" {
		msgBox("rtspcloak", "Enter server and PSK first.", mbIconError)
		return
	}
	saveCfg(vpnCfg{Server: server, PSK: psk, Cipher: cipher, Shape: shape})

	dir := exeDir()
	if _, err := os.Stat(filepath.Join(dir, "tun2socks.exe")); err != nil {
		msgBox("rtspcloak", "tun2socks.exe not found next to this app.", mbIconError)
		return
	}
	if _, err := os.Stat(filepath.Join(dir, "wintun.dll")); err != nil {
		msgBox("rtspcloak", "wintun.dll not found next to this app (get it at wintun.net).", mbIconError)
		return
	}

	setText(hStatus, "Connecting...")
	sh := cloak.Shaping{}
	if shape {
		sh = cloak.Shaping{Enabled: true, Mode: "cbr", BitrateKbps: 3000, IntervalMs: 25,
			JitterMs: 4, FrameBytes: 1100, KeyframeEvery: 40, KeyframeMult: 3, IdleFill: true}
	}
	cl, err := cloak.RunClient(server, psk, cipher, "127.0.0.1:1080", sh, nil)
	if err != nil {
		setText(hStatus, "Error: "+err.Error())
		return
	}
	client = cl
	curServer = server
	if err := setupTunnel(server); err != nil {
		cl.Close()
		client = nil
		setText(hStatus, "Tunnel error: "+err.Error())
		return
	}
	connected = true
	setText(hBtn, "Disconnect")
	setText(hStatus, "Connected — all traffic is tunneled.\nCheck https://ipleak.net")
}

func teardown() {
	teardownTunnel(curServer)
	if client != nil {
		client.Close()
		client = nil
	}
}

func exeDir() string { p, _ := os.Executable(); return filepath.Dir(p) }

func wndProc(hwnd syscall.Handle, msg uint32, wparam, lparam uintptr) uintptr {
	switch msg {
	case wmCommand:
		if (wparam & 0xFFFF) == idBtn {
			go func() {
				onToggle()
			}()
			return 0
		}
	case wmDestroy:
		teardown()
		pPostQuitMsg.Call(0)
		return 0
	}
	r, _, _ := pDefWindowProc.Call(uintptr(hwnd), uintptr(msg), wparam, lparam)
	return r
}

func main() {
	// требуются права администратора
	if r, _, _ := pIsUserAnAdmin.Call(); r == 0 {
		msgBox("rtspcloak", "Please run this program as Administrator\n(right-click → Run as administrator).", mbIconError)
		return
	}

	hinst, _, _ := pGetModuleHandle.Call(0)
	className := u16("rtspcloakVpnWindow")
	wc := wndClassEx{
		cbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     syscall.Handle(hinst),
		hbrBackground: syscall.Handle(16), // COLOR_BTNFACE+1
		lpszClassName: className,
	}
	pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))

	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsVisible)
	r, _, _ := pCreateWindowEx.Call(0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(u16("rtspcloak VPN"))),
		style, 200, 120, 384, 430, 0, 0, hinst, 0)
	hMain = syscall.Handle(r)
	buildUI()
	pShowWindow.Call(uintptr(hMain), swShow)
	pUpdateWindow.Call(uintptr(hMain))

	var m msgT
	for {
		ret, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		pTranslateMsg.Call(uintptr(unsafe.Pointer(&m)))
		pDispatchMsg.Call(uintptr(unsafe.Pointer(&m)))
	}
}

// ───── туннелирование (как в .bat, но внутри программы, окна скрыты) ─────

func hidden(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	return c
}
func run(name string, args ...string) { hidden(name, args...).Run() }
func out(name string, args ...string) string {
	b, _ := hidden(name, args...).Output()
	return strings.TrimSpace(string(b))
}

func defaultGateway() string {
	return out("powershell", "-NoProfile", "-Command",
		"(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop")
}
func wintunName() string {
	return out("powershell", "-NoProfile", "-Command",
		"(Get-NetAdapter | Where-Object {$_.InterfaceDescription -like '*Wintun*' -and $_.Status -eq 'Up'} | Select-Object -First 1).Name")
}
func serverHost(serverPort string) string {
	if i := strings.LastIndex(serverPort, ":"); i >= 0 {
		return serverPort[:i]
	}
	return serverPort
}

func setupTunnel(server string) error {
	ip := serverHost(server)
	gw := defaultGateway()
	if gw == "" {
		return errStr("cannot detect default gateway")
	}
	run("route", "delete", ip)
	run("route", "add", ip, "mask", "255.255.255.255", gw, "metric", "1")

	t2s = hidden(filepath.Join(exeDir(), "tun2socks.exe"),
		"-device", "wintun", "-proxy", "socks5://127.0.0.1:1080", "-loglevel", "warning")
	t2s.Dir = exeDir()
	if err := t2s.Start(); err != nil {
		return err
	}
	// ждём адаптер
	name := ""
	for i := 0; i < 15 && name == ""; i++ {
		time.Sleep(time.Second)
		name = wintunName()
	}
	if name == "" {
		return errStr("Wintun adapter did not appear")
	}
	run("netsh", "interface", "ip", "set", "address", "name="+name, "static", "10.9.0.2", "255.255.255.0", "10.9.0.1")
	run("netsh", "interface", "ip", "set", "dnsservers", "name="+name, "static", "1.1.1.1", "primary")
	run("netsh", "interface", "ip", "set", "interface", name, "metric=1")
	run("route", "add", "0.0.0.0", "mask", "0.0.0.0", "10.9.0.1", "metric", "1")
	return nil
}

func teardownTunnel(server string) {
	run("route", "delete", "0.0.0.0", "mask", "0.0.0.0", "10.9.0.1")
	if server != "" {
		run("route", "delete", serverHost(server))
	}
	if t2s != nil && t2s.Process != nil {
		t2s.Process.Kill()
		t2s = nil
	}
	run("taskkill", "/f", "/im", "tun2socks.exe")
}

type errStr string

func (e errStr) Error() string { return string(e) }
