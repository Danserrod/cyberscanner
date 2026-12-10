//go:build cyberscanner_qa

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"os"
	"time"
)

func main() {
	const port = 8443
	const name = "cyberscanner-qa.invalid"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	now := time.Now()
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	listener, err := tls.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port), &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	expiration := time.AfterFunc(time.Minute, func() { listener.Close() })
	defer expiration.Stop()
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"port": port, "subject": name, "sha256": fmt.Sprintf("%x", sha256.Sum256(der)),
	}); err != nil {
		log.Fatal(err)
	}
	for {
		connection, err := listener.Accept()
		if err != nil {
			return
		}
		go func(conn *tls.Conn) {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			conn.Handshake()
		}(connection.(*tls.Conn))
	}
}
