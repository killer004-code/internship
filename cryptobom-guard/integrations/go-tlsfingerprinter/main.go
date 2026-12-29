package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"time"
)

type Fingerprint struct {
	Host         string `json:"host"`
	Port         string `json:"port"`
	TLSVersion   string `json:"tlsVersion"`
	Cipher       string `json:"cipher"`
	ALPN         string `json:"alpn"`
	ServerName   string `json:"serverName"`
	PeerNotAfter string `json:"peerNotAfter"`
}

func versionName(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

func main() {
	host := flag.String("host", "", "TLS hostname")
	port := flag.String("port", "443", "TLS port")
	serverName := flag.String("server-name", "", "SNI name; defaults to host")
	flag.Parse()
	if *host == "" {
		fmt.Fprintln(os.Stderr, "usage: go-tlsfingerprinter -host example.com [-port 443]")
		os.Exit(2)
	}
	if *serverName == "" { *serverName = *host }
	connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", net.JoinHostPort(*host, *port), &tls.Config{ServerName: *serverName, MinVersion: tls.VersionTLS10})
	if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	defer connection.Close()
	state := connection.ConnectionState()
	fingerprint := Fingerprint{Host: *host, Port: *port, TLSVersion: versionName(state.Version), Cipher: tls.CipherSuiteName(state.CipherSuite), ALPN: state.NegotiatedProtocol, ServerName: *serverName}
	if len(state.PeerCertificates) > 0 { fingerprint.PeerNotAfter = state.PeerCertificates[0].NotAfter.UTC().Format(time.RFC3339) }
	if err := json.NewEncoder(os.Stdout).Encode(fingerprint); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
}
