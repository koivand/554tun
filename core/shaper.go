package cloak

import (
	"crypto/rand"
	"encoding/binary"
	"sync"
	"time"
)

// outStream — выходной поток зашифрованных кадров. Две реализации:
//   - directOut: пишет данные сразу, как есть (форма трафика = форма активности);
//   - shapedOut: держит ритм «видеокадров» и (в cbr) постоянный битрейт с
//     паддингом, так что поток похож на камеру даже при простое.
type outStream interface {
	WriteFrame(p []byte) error // p — полный кадр мультиплексора
	Close() error
}

// ───────── прямой режим ─────────

type directOut struct{ w *aeadWriter }

func (d *directOut) WriteFrame(p []byte) error {
	d.w.mu.Lock()
	defer d.w.mu.Unlock()
	for len(p) > 0 {
		n := len(p)
		if n > maxChunk {
			n = maxChunk
		}
		if err := d.w.writeChunkLocked(p[:n]); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}
func (d *directOut) Close() error { return nil }

// ───────── шейпинг под видеопоток ─────────
//
// Каждый RTP-кадр несёт: [u16 realLen][realData][padding] до размера кадра.
// Приёмник (shapedReader) берёт realLen байт, остальное отбрасывает.
// В режиме cbr отправляется постоянное число пакетов за тик (целевой битрейт),
// недостающее добивается паддингом; при простое идут «пустые» кадры (realLen=0).
// Каждый KeyframeEvery-й кадр крупнее (как I-frame видео).

type shapedOut struct {
	w      *aeadWriter
	s      Shaping
	mu     sync.Mutex
	buf    []byte
	closed chan struct{}
	frameN uint64
}

func newShapedOut(w *aeadWriter, s Shaping) *shapedOut {
	o := &shapedOut{w: w, s: s, closed: make(chan struct{})}
	go o.pace()
	return o
}

func (o *shapedOut) WriteFrame(p []byte) error {
	o.mu.Lock()
	o.buf = append(o.buf, p...)
	o.mu.Unlock()
	return nil
}

func (o *shapedOut) Close() error {
	select {
	case <-o.closed:
	default:
		close(o.closed)
	}
	return nil
}

func (o *shapedOut) pace() {
	perTick := 1
	if o.s.Mode == "cbr" {
		bytesPerSec := o.s.BitrateKbps * 1000 / 8
		bytesPerTick := bytesPerSec * o.s.IntervalMs / 1000
		perTick = bytesPerTick / o.s.FrameBytes
		if perTick < 1 {
			perTick = 1
		}
	}
	for {
		select {
		case <-o.closed:
			return
		default:
		}
		d := o.s.IntervalMs
		if o.s.JitterMs > 0 {
			d += randInt(2*o.s.JitterMs) - o.s.JitterMs
		}
		if d < 1 {
			d = 1
		}
		time.Sleep(time.Duration(d) * time.Millisecond)

		o.frameN++
		frameBytes := o.s.FrameBytes
		if o.s.KeyframeEvery > 0 && o.frameN%uint64(o.s.KeyframeEvery) == 0 {
			frameBytes = o.s.FrameBytes * o.s.KeyframeMult
		}
		base := frameBytes - 2

		o.mu.Lock()
		packets := perTick
		if o.s.Mode == "vbr" {
			packets = (len(o.buf) + base - 1) / base
			if packets < 1 {
				if o.s.IdleFill {
					packets = 1
				} else {
					o.mu.Unlock()
					continue
				}
			}
		} else { // cbr
			if len(o.buf) == 0 && !o.s.IdleFill {
				o.mu.Unlock()
				continue
			}
		}
		for i := 0; i < packets; i++ {
			n := len(o.buf)
			if n > base {
				n = base
			}
			pt := make([]byte, frameBytes) // фикс. размер → паддинг нулями
			binary.BigEndian.PutUint16(pt, uint16(n))
			copy(pt[2:], o.buf[:n])
			o.buf = o.buf[n:]
			o.w.mu.Lock()
			err := o.w.writeChunkLocked(pt)
			o.w.mu.Unlock()
			if err != nil {
				o.mu.Unlock()
				return
			}
		}
		o.mu.Unlock()
	}
}

// shapedReader снимает паддинг с кадров шейпера.
type shapedReader struct {
	ar  *aeadReader
	buf []byte
}

func (r *shapedReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		chunk, err := r.ar.readChunk()
		if err != nil {
			return 0, err
		}
		if len(chunk) < 2 {
			continue
		}
		n := int(binary.BigEndian.Uint16(chunk))
		if 2+n > len(chunk) {
			continue
		}
		r.buf = chunk[2 : 2+n] // realLen=0 (keepalive) → остаёмся в цикле
	}
	k := copy(p, r.buf)
	r.buf = r.buf[k:]
	return k, nil
}

func randInt(max int) int {
	if max <= 0 {
		return 0
	}
	var b [4]byte
	rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) % uint32(max))
}
