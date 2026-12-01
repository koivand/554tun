// Package cloak — зашифрованный туннель, маскирующийся под поток IP-камеры
// (RTSP + RTP-over-TCP). Транспорт: X25519 + AES-256-GCM. Несёт TCP и UDP
// (UDP нужен для DNS), мультиплексируя всё в один длинный RTSP/RTP-поток.
//
// Этот пакет импортируют: cmd/rtspcloak (CLI сервера/клиента) и мобильная
// библиотека cloaktun (gomobile).
package cloak

import (
	"bufio"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	rtpInterleaveMagic = 0x24
	rtpChannel         = 0x00
	maxChunk           = 1100
	muxOpen            = 1
	muxData            = 2
	muxClose           = 3

	kindTCP = 0
	kindUDP = 1
)

// ───────── крипто и RTP-кадрирование ─────────

func hkdf(secret, salt, info []byte, n int) []byte {
	prk := hmacSum(salt, secret)
	var out, t []byte
	for i := byte(1); len(out) < n; i++ {
		h := hmac.New(sha256.New, prk)
		h.Write(t)
		h.Write(info)
		h.Write([]byte{i})
		t = h.Sum(nil)
		out = append(out, t...)
	}
	return out[:n]
}

func hmacSum(key, msg []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(msg)
	return h.Sum(nil)
}

type aeadWriter struct {
	mu      sync.Mutex
	w       io.Writer
	gcm     cipher.AEAD
	nonce   uint64
	seq     uint16
	ts      uint32
	ssrc    uint32
	pktSent uint64
}

func newAEADWriter(w io.Writer, aead cipher.AEAD, ssrc uint32) *aeadWriter {
	return &aeadWriter{w: w, gcm: aead, ssrc: ssrc}
}

func (a *aeadWriter) writeChunkLocked(p []byte) error {
	var rtp [12]byte
	rtp[0] = 0x80
	pt := byte(96)
	if a.pktSent%50 == 0 {
		pt |= 0x80
	}
	rtp[1] = pt
	binary.BigEndian.PutUint16(rtp[2:], a.seq)
	binary.BigEndian.PutUint32(rtp[4:], a.ts)
	binary.BigEndian.PutUint32(rtp[8:], a.ssrc)
	a.seq++
	a.ts += 3600
	a.pktSent++
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], a.nonce)
	a.nonce++
	ct := a.gcm.Seal(nil, nonce[:], p, rtp[:])
	body := append(rtp[:], ct...)
	var hdr [4]byte
	hdr[0] = rtpInterleaveMagic
	hdr[1] = rtpChannel
	binary.BigEndian.PutUint16(hdr[2:], uint16(len(body)))
	if _, err := a.w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := a.w.Write(body)
	return err
}

type aeadReader struct {
	r     *bufio.Reader
	gcm   cipher.AEAD
	nonce uint64
	buf   []byte
}

func newAEADReader(r *bufio.Reader, aead cipher.AEAD) *aeadReader {
	return &aeadReader{r: r, gcm: aead}
}

func (a *aeadReader) readChunk() ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(a.r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != rtpInterleaveMagic {
		return nil, errors.New("bad interleave magic")
	}
	n := int(binary.BigEndian.Uint16(hdr[2:]))
	if n < 12+16 {
		return nil, errors.New("short frame")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(a.r, body); err != nil {
		return nil, err
	}
	rtp := body[:12]
	ct := body[12:]
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], a.nonce)
	a.nonce++
	return a.gcm.Open(nil, nonce[:], ct, rtp)
}

func (a *aeadReader) Read(p []byte) (int, error) {
	for len(a.buf) == 0 {
		pt, err := a.readChunk()
		if err != nil {
			return 0, err
		}
		a.buf = pt
	}
	n := copy(p, a.buf)
	a.buf = a.buf[n:]
	return n, nil
}

// ───────── мультиплексор ─────────

type mux struct {
	out     outStream
	in      io.Reader
	mu      sync.Mutex
	streams map[uint32]*muxStream
	nextID  uint32
	client  bool
}

type muxStream struct {
	id   uint32
	kind byte
	m    *mux
	rc   chan []byte
	buf  []byte
	done chan struct{}
	once sync.Once
}

func newMux(out outStream, in io.Reader, client bool) *mux {
	m := &mux{out: out, in: in, streams: map[uint32]*muxStream{}, client: client}
	if client {
		m.nextID = 1
	} else {
		m.nextID = 2
	}
	return m
}

func (m *mux) writeFrame(typ byte, id uint32, payload []byte) error {
	data := make([]byte, 7+len(payload))
	data[0] = typ
	binary.BigEndian.PutUint32(data[1:], id)
	binary.BigEndian.PutUint16(data[5:], uint16(len(payload)))
	copy(data[7:], payload)
	return m.out.WriteFrame(data)
}

func (m *mux) newStream(id uint32, kind byte) *muxStream {
	s := &muxStream{id: id, kind: kind, m: m, rc: make(chan []byte, 64), done: make(chan struct{})}
	m.mu.Lock()
	m.streams[id] = s
	m.mu.Unlock()
	return s
}

// Read — потоковое чтение (для TCP).
func (s *muxStream) Read(p []byte) (int, error) {
	for len(s.buf) == 0 {
		select {
		case b, ok := <-s.rc:
			if !ok {
				return 0, io.EOF
			}
			s.buf = b
		case <-s.done:
			return 0, io.EOF
		}
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

// ReadMessage — чтение одного сообщения целиком (для UDP-датаграмм).
func (s *muxStream) ReadMessage() ([]byte, error) {
	select {
	case b, ok := <-s.rc:
		if !ok {
			return nil, io.EOF
		}
		return b, nil
	case <-s.done:
		return nil, io.EOF
	}
}

func (s *muxStream) Write(p []byte) (int, error) {
	if err := s.m.writeFrame(muxData, s.id, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *muxStream) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.m.writeFrame(muxClose, s.id, nil)
		s.m.mu.Lock()
		delete(s.m.streams, s.id)
		s.m.mu.Unlock()
	})
	return nil
}

func (m *mux) readLoop(onOpen func(*muxStream, byte, string)) error {
	br := bufio.NewReader(m.in)
	hdr := make([]byte, 7)
	for {
		if _, err := io.ReadFull(br, hdr); err != nil {
			return err
		}
		typ := hdr[0]
		id := binary.BigEndian.Uint32(hdr[1:])
		ln := int(binary.BigEndian.Uint16(hdr[5:]))
		payload := make([]byte, ln)
		if _, err := io.ReadFull(br, payload); err != nil {
			return err
		}
		switch typ {
		case muxOpen:
			kind := byte(kindTCP)
			target := ""
			if len(payload) >= 1 {
				kind = payload[0]
				target = string(payload[1:])
			}
			s := m.newStream(id, kind)
			if onOpen != nil {
				go onOpen(s, kind, target)
			}
		case muxData:
			m.mu.Lock()
			s := m.streams[id]
			m.mu.Unlock()
			if s != nil {
				select {
				case s.rc <- payload:
				case <-s.done:
				}
			}
		case muxClose:
			m.mu.Lock()
			s := m.streams[id]
			delete(m.streams, id)
			m.mu.Unlock()
			if s != nil {
				s.once.Do(func() { close(s.done) })
			}
		}
	}
}

func (m *mux) open(kind byte, target string) (*muxStream, error) {
	m.mu.Lock()
	id := m.nextID
	m.nextID += 2
	m.mu.Unlock()
	s := m.newStream(id, kind)
	payload := append([]byte{kind}, []byte(target)...)
	if err := m.writeFrame(muxOpen, id, payload); err != nil {
		return nil, err
	}
	return s, nil
}

// ───────── handshake ─────────

func deriveKeys(shared, master []byte) (c2s, s2c []byte) {
	okm := hkdf(shared, master, []byte("rtspcloak v1"), 64)
	return okm[:32], okm[32:]
}

func clientHandshake(conn net.Conn, br *bufio.Reader, master []byte) (c2s, s2c []byte, err error) {
	curve := ecdh.X25519()
	eph, _ := curve.GenerateKey(rand.Reader)
	cpub := eph.PublicKey().Bytes()
	auth := hmacSum(master, append(append([]byte{}, cpub...), []byte("client-hello")...))
	token := base64.RawURLEncoding.EncodeToString(append(cpub, auth...))
	req := "DESCRIBE rtsp://cam/" + token + " RTSP/1.0\r\nCSeq: 1\r\n" +
		"User-Agent: LibVLC/3.0.20 (LIVE555 Streaming Media)\r\nAccept: application/sdp\r\n\r\n"
	if _, err = conn.Write([]byte(req)); err != nil {
		return
	}
	status, headers, err := readRTSP(br)
	if err != nil {
		return nil, nil, err
	}
	if !strings.Contains(status, "200") {
		return nil, nil, fmt.Errorf("server: %s", status)
	}
	sess := headers["session"]
	if i := strings.IndexByte(sess, ';'); i >= 0 {
		sess = sess[:i]
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(sess))
	if err != nil || len(raw) != 64 {
		return nil, nil, errors.New("bad session")
	}
	spub, auth2 := raw[:32], raw[32:]
	want := hmacSum(master, append(append(append([]byte{}, spub...), cpub...), []byte("server-hello")...))
	if !hmac.Equal(auth2, want) {
		return nil, nil, errors.New("server auth failed")
	}
	srvPub, err := curve.NewPublicKey(spub)
	if err != nil {
		return nil, nil, err
	}
	shared, err := eph.ECDH(srvPub)
	if err != nil {
		return nil, nil, err
	}
	c2s, s2c = deriveKeys(shared, master)
	return c2s, s2c, nil
}

func serverHandshake(conn net.Conn, br *bufio.Reader, master []byte) (c2s, s2c []byte, ok bool) {
	line, headers, err := readRTSPRequest(br)
	if err != nil {
		return nil, nil, false
	}
	cseq := headers["cseq"]
	if cseq == "" {
		cseq = "1"
	}
	token := ""
	parts := strings.Fields(line)
	if len(parts) >= 2 {
		if i := strings.LastIndexByte(parts[1], '/'); i >= 0 {
			token = parts[1][i+1:]
		}
	}
	raw, derr := base64.RawURLEncoding.DecodeString(token)
	if derr != nil || len(raw) != 64 {
		fakeCamera(conn, cseq)
		return nil, nil, false
	}
	cpub, auth := raw[:32], raw[32:]
	want := hmacSum(master, append(append([]byte{}, cpub...), []byte("client-hello")...))
	if !hmac.Equal(auth, want) {
		fakeCamera(conn, cseq)
		return nil, nil, false
	}
	curve := ecdh.X25519()
	clientPub, err := curve.NewPublicKey(cpub)
	if err != nil {
		fakeCamera(conn, cseq)
		return nil, nil, false
	}
	eph, _ := curve.GenerateKey(rand.Reader)
	spub := eph.PublicKey().Bytes()
	auth2 := hmacSum(master, append(append(append([]byte{}, spub...), cpub...), []byte("server-hello")...))
	sess := base64.RawURLEncoding.EncodeToString(append(spub, auth2...))
	sdp := "v=0\r\no=- 0 0 IN IP4 0.0.0.0\r\ns=Media Presentation\r\nt=0 0\r\n" +
		"m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track1\r\n"
	resp := "RTSP/1.0 200 OK\r\nCSeq: " + cseq + "\r\nServer: GStreamer RTSP server\r\n" +
		"Content-Type: application/sdp\r\n" + fmt.Sprintf("Content-Length: %d\r\n", len(sdp)) +
		"Session: " + sess + ";timeout=60\r\n\r\n" + sdp
	if _, err := conn.Write([]byte(resp)); err != nil {
		return nil, nil, false
	}
	shared, err := eph.ECDH(clientPub)
	if err != nil {
		return nil, nil, false
	}
	c2s, s2c = deriveKeys(shared, master)
	return c2s, s2c, true
}

func fakeCamera(conn net.Conn, cseq string) {
	resp := "RTSP/1.0 401 Unauthorized\r\nCSeq: " + cseq + "\r\nServer: GStreamer RTSP server\r\n" +
		"WWW-Authenticate: Digest realm=\"IP Camera\", nonce=\"" + randHex(16) + "\"\r\n\r\n"
	conn.Write([]byte(resp))
}

func randHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	const hexd = "0123456789abcdef"
	out := make([]byte, n*2)
	for i, v := range b {
		out[i*2] = hexd[v>>4]
		out[i*2+1] = hexd[v&0xf]
	}
	return string(out)
}

func readRTSP(br *bufio.Reader) (status string, headers map[string]string, err error) {
	headers = map[string]string{}
	first := true
	for {
		line, e := br.ReadString('\n')
		if e != nil {
			return "", nil, e
		}
		line = strings.TrimRight(line, "\r\n")
		if first {
			status = line
			first = false
			continue
		}
		if line == "" {
			break
		}
		if i := strings.IndexByte(line, ':'); i >= 0 {
			headers[strings.ToLower(strings.TrimSpace(line[:i]))] = strings.TrimSpace(line[i+1:])
		}
	}
	if cl := headers["content-length"]; cl != "" {
		var n int
		fmt.Sscanf(cl, "%d", &n)
		io.CopyN(io.Discard, br, int64(n))
	}
	return status, headers, nil
}

func readRTSPRequest(br *bufio.Reader) (reqLine string, headers map[string]string, err error) {
	headers = map[string]string{}
	first := true
	for {
		line, e := br.ReadString('\n')
		if e != nil {
			return "", nil, e
		}
		line = strings.TrimRight(line, "\r\n")
		if first {
			reqLine = line
			first = false
			continue
		}
		if line == "" {
			break
		}
		if i := strings.IndexByte(line, ':'); i >= 0 {
			headers[strings.ToLower(strings.TrimSpace(line[:i]))] = strings.TrimSpace(line[i+1:])
		}
	}
	return reqLine, headers, nil
}

// ───────── датаграммы UDP внутри mux-потока ─────────
// формат: u16 addrLen | addr("host:port") | data

func encodeDatagram(addr string, data []byte) []byte {
	out := make([]byte, 2+len(addr)+len(data))
	binary.BigEndian.PutUint16(out, uint16(len(addr)))
	copy(out[2:], addr)
	copy(out[2+len(addr):], data)
	return out
}

func decodeDatagram(p []byte) (addr string, data []byte, ok bool) {
	if len(p) < 2 {
		return "", nil, false
	}
	n := int(binary.BigEndian.Uint16(p))
	if len(p) < 2+n {
		return "", nil, false
	}
	return string(p[2 : 2+n]), p[2+n:], true
}

// ───────── публичный API ─────────

// RunServer запускает сервер (блокирует). upstream — любые адреса.
func RunServer(listen, psk, cipherName string, sh Shaping) error {
	master := sha256.Sum256([]byte(psk))
	ln, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go serveConn(c, master[:], cipherName, sh)
	}
}

// buildIO собирает выходной/входной слой: AEAD + (опционально) шейпер.
func buildIO(conn net.Conn, br *bufio.Reader, wkey, rkey []byte, cipherName string, sh Shaping) (outStream, io.Reader, error) {
	waead, err := newAEAD(cipherName, wkey)
	if err != nil {
		return nil, nil, err
	}
	raead, err := newAEAD(cipherName, rkey)
	if err != nil {
		return nil, nil, err
	}
	aw := newAEADWriter(conn, waead, uint32(time.Now().UnixNano()))
	ar := newAEADReader(br, raead)
	var out outStream
	var in io.Reader
	if sh.Enabled {
		out = newShapedOut(aw, sh)
		in = &shapedReader{ar: ar}
	} else {
		out = &directOut{w: aw}
		in = ar
	}
	return out, in, nil
}

func serveConn(conn net.Conn, master []byte, cipherName string, sh Shaping) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	c2s, s2c, ok := serverHandshake(conn, br, master)
	if !ok {
		return
	}
	out, in, err := buildIO(conn, br, s2c, c2s, cipherName, sh)
	if err != nil {
		return
	}
	m := newMux(out, in, false)
	defer out.Close()
	m.readLoop(func(s *muxStream, kind byte, target string) {
		if kind == kindUDP {
			serverUDP(s)
			return
		}
		defer s.Close()
		up, err := net.DialTimeout("tcp", target, 10*time.Second)
		if err != nil {
			return
		}
		defer up.Close()
		pipe(s, up)
	})
}

func serverUDP(s *muxStream) {
	defer s.Close()
	uc, err := net.ListenUDP("udp", nil)
	if err != nil {
		return
	}
	defer uc.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			s.Write(encodeDatagram(from.String(), buf[:n]))
		}
	}()
	for {
		msg, err := s.ReadMessage()
		if err != nil {
			return
		}
		addr, data, ok := decodeDatagram(msg)
		if !ok {
			continue
		}
		ua, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			continue
		}
		uc.WriteToUDP(data, ua)
	}
}

// Protector защищает исходящий сокет от зацикливания через VPN (Android).
type Protector func(fd uintptr)

// Client — запущенный клиент с локальным SOCKS5.
type Client struct {
	ln     net.Listener
	server string
	master []byte
	cipher string
	sh     Shaping
	prot   Protector
	mu     sync.Mutex
	cur    *mux
}

// RunClient поднимает SOCKS5 на socksListen и держит туннель к server.
// protect может быть nil (на ПК). На Android передайте функцию, вызывающую
// VpnService.protect(fd). cipherName и sh должны совпадать с сервером.
func RunClient(server, psk, cipherName, socksListen string, sh Shaping, protect Protector) (*Client, error) {
	master := sha256.Sum256([]byte(psk))
	ln, err := net.Listen("tcp", socksListen)
	if err != nil {
		return nil, err
	}
	c := &Client{ln: ln, server: server, master: master[:], cipher: cipherName, sh: sh, prot: protect}
	go c.acceptLoop()
	return c, nil
}

func (c *Client) Addr() string { return c.ln.Addr().String() }
func (c *Client) Close() error { return c.ln.Close() }

func (c *Client) dialServer() (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	if c.prot != nil {
		d.Control = func(network, address string, rc syscall.RawConn) error {
			return rc.Control(func(fd uintptr) { c.prot(fd) })
		}
	}
	return d.Dial("tcp", c.server)
}

func (c *Client) getMux() (*mux, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur != nil {
		return c.cur, nil
	}
	conn, err := c.dialServer()
	if err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	c2s, s2c, err := clientHandshake(conn, br, c.master)
	if err != nil {
		conn.Close()
		return nil, err
	}
	out, in, err := buildIO(conn, br, c2s, s2c, c.cipher, c.sh)
	if err != nil {
		conn.Close()
		return nil, err
	}
	m := newMux(out, in, true)
	c.cur = m
	go func() {
		m.readLoop(nil)
		out.Close()
		c.mu.Lock()
		if c.cur == m {
			c.cur = nil
		}
		c.mu.Unlock()
		conn.Close()
	}()
	return m, nil
}

func (c *Client) acceptLoop() {
	for {
		conn, err := c.ln.Accept()
		if err != nil {
			return
		}
		go c.handleSocks(conn)
	}
}

func (c *Client) handleSocks(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	ver, _ := br.ReadByte()
	if ver != 5 {
		return
	}
	nm, _ := br.ReadByte()
	io.CopyN(io.Discard, br, int64(nm))
	conn.Write([]byte{5, 0})

	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return
	}
	cmd := hdr[1]
	host, err := readSocksAddr(br, hdr[3])
	if err != nil {
		return
	}
	var pb [2]byte
	io.ReadFull(br, pb[:])
	port := binary.BigEndian.Uint16(pb[:])

	switch cmd {
	case 1: // CONNECT (TCP)
		m, err := c.getMux()
		if err != nil {
			conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		s, err := m.open(kindTCP, fmt.Sprintf("%s:%d", host, port))
		if err != nil {
			conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
		defer s.Close()
		conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		pipe(&connWrap{r: br, Conn: conn}, s)
	case 3: // UDP ASSOCIATE
		c.handleUDPAssociate(conn)
	default:
		conn.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
	}
}

func (c *Client) handleUDPAssociate(ctrl net.Conn) {
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		ctrl.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer uc.Close()
	la := uc.LocalAddr().(*net.UDPAddr)
	reply := []byte{5, 0, 0, 1}
	reply = append(reply, la.IP.To4()...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(la.Port))
	reply = append(reply, pb[:]...)
	ctrl.Write(reply)

	m, err := c.getMux()
	if err != nil {
		return
	}
	s, err := m.open(kindUDP, "")
	if err != nil {
		return
	}
	defer s.Close()

	var clientAddr *net.UDPAddr
	var caMu sync.Mutex

	// ответы из туннеля → приложению
	go func() {
		for {
			msg, err := s.ReadMessage()
			if err != nil {
				return
			}
			src, data, ok := decodeDatagram(msg)
			if !ok {
				continue
			}
			caMu.Lock()
			ca := clientAddr
			caMu.Unlock()
			if ca == nil {
				continue
			}
			ua, _ := net.ResolveUDPAddr("udp", src)
			out := buildSocksUDP(ua, data)
			uc.WriteToUDP(out, ca)
		}
	}()
	// когда управляющее TCP закрыто — завершаем
	go func() { io.Copy(io.Discard, ctrl); s.Close(); uc.Close() }()

	buf := make([]byte, 65535)
	for {
		n, from, err := uc.ReadFromUDP(buf)
		if err != nil {
			return
		}
		caMu.Lock()
		clientAddr = from
		caMu.Unlock()
		dstAddr, payload, ok := parseSocksUDP(buf[:n])
		if !ok {
			continue
		}
		s.Write(encodeDatagram(dstAddr, payload))
	}
}

func readSocksAddr(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		b := make([]byte, 4)
		io.ReadFull(br, b)
		return net.IP(b).String(), nil
	case 3:
		l, _ := br.ReadByte()
		b := make([]byte, l)
		io.ReadFull(br, b)
		return string(b), nil
	case 4:
		b := make([]byte, 16)
		io.ReadFull(br, b)
		return net.IP(b).String(), nil
	}
	return "", errors.New("bad atyp")
}

// SOCKS5 UDP: RSV(2) FRAG(1) ATYP ADDR PORT DATA
func parseSocksUDP(p []byte) (addr string, data []byte, ok bool) {
	if len(p) < 4 || p[2] != 0 {
		return "", nil, false
	}
	i := 3
	var host string
	switch p[i] {
	case 1:
		if len(p) < i+1+4+2 {
			return "", nil, false
		}
		host = net.IP(p[i+1 : i+5]).String()
		i += 5
	case 3:
		l := int(p[i+1])
		if len(p) < i+2+l+2 {
			return "", nil, false
		}
		host = string(p[i+2 : i+2+l])
		i += 2 + l
	case 4:
		if len(p) < i+1+16+2 {
			return "", nil, false
		}
		host = net.IP(p[i+1 : i+17]).String()
		i += 17
	default:
		return "", nil, false
	}
	port := binary.BigEndian.Uint16(p[i : i+2])
	i += 2
	return fmt.Sprintf("%s:%d", host, port), p[i:], true
}

func buildSocksUDP(src *net.UDPAddr, data []byte) []byte {
	out := []byte{0, 0, 0}
	if src != nil && src.IP.To4() != nil {
		out = append(out, 1)
		out = append(out, src.IP.To4()...)
		var pb [2]byte
		binary.BigEndian.PutUint16(pb[:], uint16(src.Port))
		out = append(out, pb[:]...)
	} else {
		out = append(out, 1, 0, 0, 0, 0, 0, 0)
	}
	return append(out, data...)
}

type connWrap struct {
	r *bufio.Reader
	net.Conn
}

func (w *connWrap) Read(p []byte) (int, error) { return w.r.Read(p) }

func pipe(a, b io.ReadWriteCloser) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
}
