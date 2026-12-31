package services

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
)

func TestOTConfigRoundTrip(t *testing.T) {
	in := OTSensorConfig{
		TargetHost: "10.100.1.10",
		TargetPort: 502,
		UnitID:     1,
		TimeoutSec: 5,
	}
	enc, err := EncryptOTConfig(in)
	if err != nil {
		t.Fatalf("EncryptOTConfig failed: %v", err)
	}
	if !strings.HasPrefix(enc, "v1:") || strings.Contains(enc, in.TargetHost) {
		t.Fatalf("expected encrypted v1 ciphertext without plaintext host, got %q", enc)
	}
	out, err := DecryptOTConfig(enc)
	if err != nil {
		t.Fatalf("DecryptOTConfig failed: %v", err)
	}
	if out != in {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", out, in)
	}
	if _, err := DecryptOTConfig("v1:invalid-ciphertext"); err == nil {
		t.Fatalf("expected invalid ciphertext to fail decryption")
	}
}

func TestOTIngestTokenGeneration(t *testing.T) {
	t1, h1, p1, err := GenerateOTIngestToken()
	if err != nil {
		t.Fatalf("GenerateOTIngestToken failed: %v", err)
	}
	t2, h2, _, err := GenerateOTIngestToken()
	if err != nil {
		t.Fatalf("second GenerateOTIngestToken failed: %v", err)
	}
	if !strings.HasPrefix(t1, "xclk_ot_") || p1 != t1[:14] {
		t.Fatalf("unexpected token format: token=%q prefix=%q", t1, p1)
	}
	if t1 == t2 || h1 == h2 {
		t.Fatalf("expected unique tokens and hashes")
	}
	if HashOTIngestToken(t1) != h1 {
		t.Fatalf("HashOTIngestToken mismatch")
	}
}

func TestIsPublicIPAndProtocolNormalization(t *testing.T) {
	if IsPublicIP("10.100.0.5") || IsPublicIP("192.168.1.10") || IsPublicIP("172.16.0.1") || IsPublicIP("127.0.0.1") || IsPublicIP("") {
		t.Fatalf("private/loopback/empty IPs must NOT be classified as internet-exposed public IPs")
	}
	if !IsPublicIP("203.0.113.10") || !IsPublicIP("8.8.8.8") {
		t.Fatalf("routable public IPs must be classified as internet-exposed")
	}
	if got := NormalizeOTProtocolLabel("Modbus/TCP"); got != "Modbus TCP" {
		t.Fatalf("NormalizeOTProtocolLabel(Modbus/TCP) = %q, want Modbus TCP", got)
	}
	if got := NormalizeOTProtocolLabel("OPC-UA"); got != "OPC UA" {
		t.Fatalf("NormalizeOTProtocolLabel(OPC-UA) = %q, want OPC UA", got)
	}
}

func TestProbeOTSensorModbusReadOnlyDeviceID(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	// Mock read-only Modbus TCP server answering FC 0x2B / MEI 0x0E Read Device Identification
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req := make([]byte, 11)
		if _, err := io.ReadFull(conn, req); err != nil {
			return
		}
		// Verify strictly read-only FC 0x2B / MEI 0x0E
		if req[7] != 0x2B || req[8] != 0x0E {
			return
		}
		vendor := "Siemens"
		product := "S7-1500"
		fw := "v3.1.0"
		pdu := []byte{0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x03}
		pdu = append(pdu, 0x00, byte(len(vendor)))
		pdu = append(pdu, []byte(vendor)...)
		pdu = append(pdu, 0x01, byte(len(product)))
		pdu = append(pdu, []byte(product)...)
		pdu = append(pdu, 0x02, byte(len(fw)))
		pdu = append(pdu, []byte(fw)...)
		mbap := make([]byte, 7)
		copy(mbap[0:4], req[0:4])
		binary.BigEndian.PutUint16(mbap[4:6], uint16(len(pdu)+1))
		mbap[6] = req[6]
		_, _ = conn.Write(append(mbap, pdu...))
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port := 0
	for _, ch := range portStr {
		port = port*10 + int(ch-'0')
	}

	res, err := ProbeOTSensor(context.Background(), "modbus_tcp", OTSensorConfig{
		TargetHost: host,
		TargetPort: port,
		UnitID:     1,
		TimeoutSec: 3,
	})
	if err != nil || !res.Connected {
		t.Fatalf("ProbeOTSensor failed: res=%+v err=%v", res, err)
	}
	if res.Vendor != "Siemens" || res.Product != "S7-1500" || res.Firmware != "v3.1.0" {
		t.Fatalf("unexpected Modbus Device ID response: %+v", res)
	}
}
