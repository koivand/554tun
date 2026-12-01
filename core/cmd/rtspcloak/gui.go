package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/rtspcloak/cloak"
)

// Графический интерфейс: локальная веб-страница + авто-открытие браузера.
// Один exe, без внешних зависимостей; тот же транспорт cloak.

type guiState struct {
	mu     sync.Mutex
	client *cloak.Client
	cfg    guiCfg
	errMsg string
}

type guiCfg struct {
	Server string `json:"server"`
	PSK    string `json:"psk"`
	Cipher string `json:"cipher"`
	Socks  string `json:"socks"`
	Shape  int    `json:"shape"`
}

var gs guiState

func guiCfgPath() string {
	dir, err := os.UserConfigDir()
	if err != nil || dir == "" {
		dir = "."
	}
	d := filepath.Join(dir, "rtspcloak")
	os.MkdirAll(d, 0700)
	return filepath.Join(d, "gui.json")
}

func loadGUICfg() guiCfg {
	c := guiCfg{Cipher: "aes-256-gcm", Socks: "127.0.0.1:1080", Shape: 0}
	b, err := os.ReadFile(guiCfgPath())
	if err == nil {
		json.Unmarshal(b, &c)
	}
	if c.Cipher == "" {
		c.Cipher = "aes-256-gcm"
	}
	if c.Socks == "" {
		c.Socks = "127.0.0.1:1080"
	}
	return c
}

func saveGUICfg(c guiCfg) {
	b, _ := json.MarshalIndent(c, "", "  ")
	os.WriteFile(guiCfgPath(), b, 0600)
}

func runGUI() {
	gs.cfg = loadGUICfg()

	mux := http.NewServeMux()
	mux.HandleFunc("/", handleIndex)
	mux.HandleFunc("/status", handleStatus)
	mux.HandleFunc("/connect", handleConnect)
	mux.HandleFunc("/disconnect", handleDisconnect)

	// выбрать свободный порт (предпочтительно 8765)
	var ln net.Listener
	var err error
	addr := "127.0.0.1:8765"
	for _, p := range []string{"127.0.0.1:8765", "127.0.0.1:8766", "127.0.0.1:0"} {
		ln, err = net.Listen("tcp", p)
		if err == nil {
			addr = ln.Addr().String()
			break
		}
	}
	if err != nil {
		fmt.Println("не удалось открыть локальный порт:", err)
		return
	}
	url := "http://" + addr + "/"
	fmt.Println("rtspcloak GUI:", url)
	openBrowser(url)
	http.Serve(ln, mux)
}

func openBrowser(url string) {
	var c *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		c = exec.Command("cmd", "/c", "start", "", url)
	case "darwin":
		c = exec.Command("open", url)
	default:
		c = exec.Command("xdg-open", url)
	}
	c.Start()
}

// writeStatusJSON сам берёт блокировку — вызывать БЕЗ удержания gs.mu.
func writeStatusJSON(w http.ResponseWriter) {
	gs.mu.Lock()
	connected := gs.client != nil
	socks := ""
	if connected {
		socks = gs.client.Addr()
	}
	em := gs.errMsg
	gs.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"connected": connected, "socks": socks, "error": em,
	})
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	writeStatusJSON(w)
}

func handleConnect(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	c := guiCfg{
		Server: strings.TrimSpace(r.FormValue("server")),
		PSK:    r.FormValue("psk"),
		Cipher: strings.TrimSpace(r.FormValue("cipher")),
		Socks:  strings.TrimSpace(r.FormValue("socks")),
	}
	c.Shape, _ = strconv.Atoi(strings.TrimSpace(r.FormValue("shape")))
	if c.Cipher == "" {
		c.Cipher = "aes-256-gcm"
	}
	if c.Socks == "" {
		c.Socks = "127.0.0.1:1080"
	}

	sh := cloak.Shaping{}
	if c.Shape > 0 {
		sh = cloak.Shaping{Enabled: true, Mode: "cbr", BitrateKbps: c.Shape,
			IntervalMs: 25, JitterMs: 4, FrameBytes: 1100,
			KeyframeEvery: 40, KeyframeMult: 3, IdleFill: true}
	}

	gs.mu.Lock()
	if gs.client != nil {
		gs.client.Close()
		gs.client = nil
	}
	gs.errMsg = ""
	gs.cfg = c
	saveGUICfg(c)
	if c.Server == "" || c.PSK == "" {
		gs.errMsg = "укажите сервер и PSK"
	} else {
		cl, err := cloak.RunClient(c.Server, c.PSK, c.Cipher, c.Socks, sh, nil)
		if err != nil {
			gs.errMsg = err.Error()
		} else {
			gs.client = cl
		}
	}
	gs.mu.Unlock()
	writeStatusJSON(w)
}

func handleDisconnect(w http.ResponseWriter, r *http.Request) {
	gs.mu.Lock()
	if gs.client != nil {
		gs.client.Close()
		gs.client = nil
	}
	gs.errMsg = ""
	gs.mu.Unlock()
	writeStatusJSON(w)
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	gs.mu.Lock()
	c := gs.cfg
	gs.mu.Unlock()
	page := guiHTML
	rep := strings.NewReplacer(
		"{{server}}", htmlEsc(c.Server),
		"{{psk}}", htmlEsc(c.PSK),
		"{{socks}}", htmlEsc(c.Socks),
		"{{shape}}", strconv.Itoa(c.Shape),
		"{{sel256}}", selIf(c.Cipher, "aes-256-gcm"),
		"{{sel128}}", selIf(c.Cipher, "aes-128-gcm"),
	)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, rep.Replace(page))
}

func selIf(a, b string) string {
	if a == b {
		return " selected"
	}
	return ""
}
func htmlEsc(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;")
	return r.Replace(s)
}

const guiHTML = `<!doctype html><html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>rtspcloak</title><style>
*{box-sizing:border-box}body{margin:0;background:#0f1216;color:#e8edf2;
font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif;display:flex;justify-content:center}
.card{width:100%;max-width:440px;padding:28px 24px}
h1{font-size:20px;margin:0 0 4px}.sub{color:#8b97a6;font-size:13px;margin:0 0 20px}
label{display:block;font-size:13px;color:#aab6c4;margin:14px 0 5px}
input,select{width:100%;padding:10px 12px;background:#171c22;border:1px solid #2a323c;
border-radius:8px;color:#e8edf2;font-size:14px}
input:focus,select:focus{outline:none;border-color:#4c8bf5}
button{width:100%;margin-top:22px;padding:12px;border:0;border-radius:8px;
font-size:15px;font-weight:600;cursor:pointer}
.conn{background:#4c8bf5;color:#fff}.disc{background:#2a323c;color:#e8edf2}
.status{margin-top:18px;padding:12px 14px;border-radius:8px;font-size:14px;background:#171c22;border:1px solid #2a323c}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:7px;vertical-align:middle}
.on{background:#3ecf8e}.off{background:#6b7682}.err{color:#ff6b6b;margin-top:8px;font-size:13px;word-break:break-word}
.row{display:flex;gap:10px}.row>div{flex:1}.hint{color:#6b7682;font-size:12px;margin-top:6px}
code{background:#0b0e11;padding:2px 6px;border-radius:5px;color:#9fd0ff}
</style></head><body><div class="card">
<h1>rtspcloak</h1><p class="sub">зашифрованный туннель под видом IP-камеры</p>
<label>Сервер (IP:порт)</label><input id="server" value="{{server}}" placeholder="203.0.113.7:554">
<label>PSK (общий секрет)</label><input id="psk" type="password" value="{{psk}}">
<div class="row"><div>
<label>Шифр</label><select id="cipher">
<option value="aes-256-gcm"{{sel256}}>aes-256-gcm</option>
<option value="aes-128-gcm"{{sel128}}>aes-128-gcm</option></select>
</div><div>
<label>Шейпинг, кбит/с (0=выкл)</label><input id="shape" type="number" value="{{shape}}" min="0">
</div></div>
<label>Локальный SOCKS5</label><input id="socks" value="{{socks}}">
<button id="btn" class="conn">Подключить</button>
<div class="status"><span id="dot" class="dot off"></span><span id="st">Отключено</span>
<div id="err" class="err"></div><div id="hint" class="hint"></div></div>
</div><script>
let connected=false;
async function refresh(){
 try{let r=await fetch('/status');let j=await r.json();
  connected=j.connected;
  document.getElementById('dot').className='dot '+(j.connected?'on':'off');
  document.getElementById('st').textContent=j.connected?'Подключено':'Отключено';
  document.getElementById('err').textContent=j.error||'';
  document.getElementById('hint').innerHTML=j.connected?('Направьте приложения на SOCKS5 <code>'+j.socks+'</code>'):'';
  let b=document.getElementById('btn');
  b.textContent=j.connected?'Отключить':'Подключить';
  b.className=j.connected?'disc':'conn';
 }catch(e){}
}
document.getElementById('btn').onclick=async()=>{
 if(connected){await fetch('/disconnect',{method:'POST'});}
 else{let f=new URLSearchParams();
  for(let id of ['server','psk','cipher','shape','socks'])f.append(id,document.getElementById(id).value);
  await fetch('/connect',{method:'POST',body:f});}
 refresh();
};
refresh();setInterval(refresh,2000);
</script></body></html>`
