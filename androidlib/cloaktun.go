// Package cloaktun is the gomobile wrapper. It exports Start/Stop for the
// Android VpnService: it brings up the cloak SOCKS client and funnels all
// device traffic TUN -> SOCKS through tun2socks.
//
// Build into an AAR (on a machine with the Android NDK and network access):
//
//	go install golang.org/x/mobile/cmd/gomobile@latest
//	gomobile init
//	gomobile bind -target=android -androidapi 21 \
//	    -o ../android/app/libs/cloaktun.aar github.com/rtspcloak/cloaktun
package cloaktun

import (
	"fmt"
	"sync"

	"github.com/rtspcloak/cloak"
	"github.com/xjasonlyu/tun2socks/v2/engine"
)

// Protector is implemented on the Android side and calls VpnService.protect(fd)
// so the socket going out to the server does not loop back into the VPN.
type Protector interface {
	Protect(fd int32) bool
}

var (
	mu      sync.Mutex
	cli     *cloak.Client
	running bool
)

// Start brings up the tunnel.
//
//	cipher    — "chacha20-ietf-poly1305" | "aes-256-gcm" | "aes-128-gcm"
//	shapeKbps — 0 = off; >0 = constant bitrate (camera camouflage)
//	server    — "IP:port" of your VPS (e.g. "203.0.113.7:554")
//	psk       — shared secret
//	tunFd     — file descriptor from VpnService.establish().detachFd()
//	mtu       — TUN MTU (e.g. 1500)
//	p         — Protector (may be nil)
func Start(server, psk, cipher string, tunFd int32, mtu int32, shapeKbps int32, p Protector) error {
	mu.Lock()
	defer mu.Unlock()
	if running {
		return fmt.Errorf("already running")
	}
	var prot cloak.Protector
	if p != nil {
		prot = func(fd uintptr) { p.Protect(int32(fd)) }
	}
	sh := cloak.Shaping{}
	if shapeKbps > 0 {
		sh = cloak.Shaping{Enabled: true, Mode: "cbr", BitrateKbps: int(shapeKbps),
			IntervalMs: 25, JitterMs: 4, FrameBytes: 1100,
			KeyframeEvery: 40, KeyframeMult: 3, IdleFill: true}
	}
	c, err := cloak.RunClient(server, psk, cipher, "127.0.0.1:0", sh, prot)
	if err != nil {
		return err
	}
	key := &engine.Key{
		Device:   fmt.Sprintf("fd://%d", tunFd),
		Proxy:    "socks5://" + c.Addr(),
		MTU:      int(mtu),
		LogLevel: "warning",
	}
	engine.Insert(key)
	engine.Start()
	cli = c
	running = true
	return nil
}

// Stop tears the tunnel down.
func Stop() {
	mu.Lock()
	defer mu.Unlock()
	if !running {
		return
	}
	engine.Stop()
	if cli != nil {
		cli.Close()
		cli = nil
	}
	running = false
}

// Running reports the current state.
func Running() bool {
	mu.Lock()
	defer mu.Unlock()
	return running
}
