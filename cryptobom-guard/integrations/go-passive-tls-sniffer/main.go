package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strconv"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

type hello struct {
	Direction string `json:"direction"`
	Version   string `json:"version"`
	Cipher    uint16 `json:"cipher,omitempty"`
}

func tlsVersion(value uint16) string {
	switch value {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04x", value)
	}
}

func parseHello(payload []byte) (hello, bool) {
	if len(payload) < 11 || payload[0] != 22 || (payload[5] != 1 && payload[5] != 2) {
		return hello{}, false
	}
	version := binary.BigEndian.Uint16(payload[9:11])
	handshakeType := payload[5]
	direction := "client"
	if handshakeType == 2 { direction = "server" }
	result := hello{Direction: direction, Version: tlsVersion(version)}
	if handshakeType == 2 && len(payload) >= 44 {
		offset := 5 + 4 + 2 + 32
		sessionLength := int(payload[offset])
		offset += 1 + sessionLength
		if offset+2 <= len(payload) { result.Cipher = binary.BigEndian.Uint16(payload[offset : offset+2]) }
	}
	return result, true
}

func printDevices() error {
	devices, err := pcap.FindAllDevs()
	if err != nil { return err }
	for index, device := range devices {
		fmt.Printf("%d: %s - %s\n", index, device.Name, device.Description)
	}
	return nil
}

func resolveDevice(spec string) (string, error) {
	if index, err := strconv.Atoi(spec); err == nil {
		devices, findErr := pcap.FindAllDevs()
		if findErr != nil { return "", findErr }
		if index < 0 || index >= len(devices) { return "", fmt.Errorf("interface index %d is out of range; use -list", index) }
		return devices[index].Name, nil
	}
	return spec, nil
}

func main() {
	iface := flag.String("interface", "", "capture interface, for example 1 or Ethernet")
	filter := flag.String("filter", "tcp port 443", "BPF filter")
	list := flag.Bool("list", false, "list available capture interfaces")
	flag.Parse()
	if *list {
		if err := printDevices(); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
		return
	}
	if *iface == "" {
		fmt.Fprintln(os.Stderr, "usage: go-passive-tls-sniffer -list | -interface <index-or-device> [-filter 'tcp port 443']")
		os.Exit(2)
	}
	device, err := resolveDevice(*iface)
	if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	handle, err := pcap.OpenLive(device, 65535, true, pcap.BlockForever)
	if err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	defer handle.Close()
	if err := handle.SetBPFFilter(*filter); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	packets := gopacket.NewPacketSource(handle, handle.LinkType()).Packets()
	for packet := range packets {
		layer := packet.Layer(layers.LayerTypeTCP)
		if layer == nil { continue }
		payload := layer.(*layers.TCP).Payload
		if result, ok := parseHello(payload); ok { _ = json.NewEncoder(os.Stdout).Encode(result) }
	}
}
