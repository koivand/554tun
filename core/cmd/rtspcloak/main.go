// CLI: сервер на VPS и настольный клиент (SOCKS5).
// Запуск через конфиг-файл:   rtspcloak -c /etc/rtspcloak.json
// или флагами (быстрый старт): rtspcloak server -listen ... -psk ...
package main

import (
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/rtspcloak/cloak"
)

func main() {
	// без аргументов (двойной клик по exe) или "gui" → графический интерфейс
	if len(os.Args) < 2 || os.Args[1] == "gui" {
		runGUI()
		return
	}

	// режим конфиг-файла
	if os.Args[1] == "-c" || os.Args[1] == "--config" {
		if len(os.Args) < 3 {
			log.Fatal("укажите путь: rtspcloak -c config.json")
		}
		cfg, err := cloak.LoadConfig(os.Args[2])
		if err != nil {
			log.Fatal("конфиг: ", err)
		}
		runFromConfig(cfg)
		return
	}

	switch os.Args[1] {
	case "server":
		fs := flag.NewFlagSet("server", flag.ExitOnError)
		listen := fs.String("listen", "0.0.0.0:554", "адрес прослушивания")
		psk := fs.String("psk", "", "общий секрет")
		cipher := fs.String("cipher", "aes-256-gcm", "шифр")
		shape := fs.Bool("shape", false, "включить шейпинг под видео")
		fs.Parse(os.Args[2:])
		if *psk == "" {
			log.Fatal("нужен -psk")
		}
		cfg := &cloak.Config{Cipher: *cipher, Shaping: cloak.Shaping{Enabled: *shape}}
		cfg.FillShapingDefaults()
		log.Printf("сервер слушает %s (шифр %s, шейпинг=%v)", *listen, *cipher, *shape)
		log.Fatal(cloak.RunServer(*listen, *psk, *cipher, cfg.Shaping))
	case "client":
		fs := flag.NewFlagSet("client", flag.ExitOnError)
		server := fs.String("server", "", "адрес сервера host:port")
		psk := fs.String("psk", "", "общий секрет")
		cipher := fs.String("cipher", "aes-256-gcm", "шифр")
		socks := fs.String("socks", "127.0.0.1:1080", "локальный SOCKS5")
		shape := fs.Bool("shape", false, "включить шейпинг под видео")
		fs.Parse(os.Args[2:])
		if *server == "" || *psk == "" {
			log.Fatal("нужны -server и -psk")
		}
		cfg := &cloak.Config{Cipher: *cipher, Shaping: cloak.Shaping{Enabled: *shape}}
		cfg.FillShapingDefaults()
		c, err := cloak.RunClient(*server, *psk, *cipher, *socks, cfg.Shaping, nil)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("клиент: SOCKS5 на %s → сервер %s (шифр %s, шейпинг=%v)", c.Addr(), *server, *cipher, *shape)
		select {}
	default:
		usage()
	}
}

func runFromConfig(cfg *cloak.Config) {
	switch cfg.Mode {
	case "server":
		log.Printf("сервер %s (шифр %s, шейпинг=%v)", cfg.Listen, cfg.Cipher, cfg.Shaping.Enabled)
		log.Fatal(cloak.RunServer(cfg.Listen, cfg.PSK, cfg.Cipher, cfg.Shaping))
	case "client":
		c, err := cloak.RunClient(cfg.Server, cfg.PSK, cfg.Cipher, cfg.Socks, cfg.Shaping, nil)
		if err != nil {
			log.Fatal(err)
		}
		log.Printf("клиент SOCKS5 %s → %s (шифр %s, шейпинг=%v)", c.Addr(), cfg.Server, cfg.Cipher, cfg.Shaping.Enabled)
		select {}
	default:
		log.Fatal("mode должен быть server или client")
	}
}

func usage() {
	fmt.Println("использование:")
	fmt.Println("  rtspcloak -c config.json")
	fmt.Println("  rtspcloak server -listen 0.0.0.0:554 -psk SECRET [-cipher chacha20-ietf-poly1305] [-shape]")
	fmt.Println("  rtspcloak client -server IP:554 -psk SECRET [-cipher ...] [-socks 127.0.0.1:1080] [-shape]")
	os.Exit(1)
}
