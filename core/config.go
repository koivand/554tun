package cloak

import (
	"encoding/json"
	"os"
	"strings"
)

// Config — гибкий конфиг для сервера и клиента (JSON с поддержкой
// строчных комментариев // и #).
type Config struct {
	Mode   string `json:"mode"`   // "server" | "client"
	Listen string `json:"listen"` // сервер: "0.0.0.0:554"
	Server string `json:"server"` // клиент: "IP:554"
	PSK    string `json:"psk"`    // общий секрет (обяз.)
	Cipher string `json:"cipher"` // см. cipher.go; по умолчанию aes-256-gcm
	Socks  string `json:"socks"`  // клиент: локальный SOCKS5

	Shaping Shaping `json:"shaping"`
}

// Shaping — параметры маскировки формы трафика под видеопоток камеры.
// enabled и наличие шейпинга ДОЛЖНЫ совпадать на сервере и клиенте
// (иначе расшифровка кадров не сойдётся). bitrate/interval — локальные.
type Shaping struct {
	Enabled       bool   `json:"enabled"`
	Mode          string `json:"mode"`           // "cbr" (постоянный битрейт) | "vbr" (только ритм кадров)
	BitrateKbps   int    `json:"bitrate_kbps"`   // целевой битрейт в cbr
	IntervalMs    int    `json:"interval_ms"`    // период «кадра» (камера ~25-40 fps)
	JitterMs      int    `json:"jitter_ms"`      // случайный разброс периода
	FrameBytes    int    `json:"frame_bytes"`    // размер одного RTP-пакета полезной части
	KeyframeEvery int    `json:"keyframe_every"` // каждый N-й кадр — «keyframe» (крупнее)
	KeyframeMult  int    `json:"keyframe_mult"`  // во сколько раз крупнее keyframe
	IdleFill      bool   `json:"idle_fill"`      // слать кадры даже без данных (постоянный поток)
}

// defaults заполняет разумные значения.
func (c *Config) applyDefaults() {
	if c.Cipher == "" {
		c.Cipher = "aes-256-gcm"
	}
	if c.Socks == "" {
		c.Socks = "127.0.0.1:1080"
	}
	s := &c.Shaping
	if s.Mode == "" {
		s.Mode = "cbr"
	}
	if s.BitrateKbps == 0 {
		s.BitrateKbps = 3000
	}
	if s.IntervalMs == 0 {
		s.IntervalMs = 25
	}
	if s.FrameBytes == 0 {
		s.FrameBytes = 1100
	}
	if s.KeyframeEvery == 0 {
		s.KeyframeEvery = 40
	}
	if s.KeyframeMult == 0 {
		s.KeyframeMult = 3
	}
}

// FillShapingDefaults заполняет дефолты шейпинга (для флагового режима CLI).
func (c *Config) FillShapingDefaults() { c.applyDefaults() }

// LoadConfig читает JSON-файл (с комментариями) и применяет значения по умолчанию.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") {
			continue
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	var cfg Config
	if err := json.Unmarshal([]byte(b.String()), &cfg); err != nil {
		return nil, err
	}
	cfg.applyDefaults()
	return &cfg, nil
}
