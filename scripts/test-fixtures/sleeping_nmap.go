//go:build cyberscanner_qa

package main

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Println("Nmap version 7.991\nPlatform: prueba local")
		return
	}
	marker := os.Getenv("CYBERSCANNER_QA_CHILD")
	if marker == "" {
		os.Exit(2)
	}
	fmt.Print(`<nmaprun scanner="nmap"><host>`)
	if err := os.WriteFile(marker, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		os.Exit(2)
	}
	time.Sleep(30 * time.Second)
}
