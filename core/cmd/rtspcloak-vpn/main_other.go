//go:build !windows

package main

import "fmt"

func main() { fmt.Println("rtspcloak-vpn: this GUI build is Windows-only") }
