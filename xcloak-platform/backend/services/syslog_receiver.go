package services

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strconv"
	"sync/atomic"
	"time"

	"xcloak-platform/models"
	"xcloak-platform/repositories"
)

type SyslogListenerStatus struct {
	Status string `json:"status"`
	Port   int    `json:"port"`
}

var syslogUDPStatus, syslogTCPStatus atomic.Pointer[SyslogListenerStatus]

func SyslogStatus() (udp, tcp SyslogListenerStatus) {
	udp, tcp = SyslogListenerStatus{Status: "unavailable"}, SyslogListenerStatus{Status: "unavailable"}
	if status := syslogUDPStatus.Load(); status != nil {
		udp = *status
	}
	if status := syslogTCPStatus.Load(); status != nil {
		tcp = *status
	}
	return udp, tcp
}

func setSyslogStatus(target *atomic.Pointer[SyslogListenerStatus], addr, status string) {
	_, portText, splitErr := net.SplitHostPort(addr)
	port := 0
	if splitErr == nil {
		if parsed, convErr := strconv.Atoi(portText); convErr == nil {
			port = parsed
		}
	}
	target.Store(&SyslogListenerStatus{Status: status, Port: port})
}

// StartSyslogReceiver starts UDP and TCP syslog listeners.
// Bind addresses are read from SYSLOG_UDP_ADDR / SYSLOG_TCP_ADDR env vars;
// defaults to :514 (requires root) — use :5514 in dev without root.
// A bind failure is logged but non-fatal so the rest of the API still starts.
func StartSyslogReceiver() {
	udpAddr := os.Getenv("SYSLOG_UDP_ADDR")
	if udpAddr == "" {
		udpAddr = ":514"
	}
	tcpAddr := os.Getenv("SYSLOG_TCP_ADDR")
	if tcpAddr == "" {
		tcpAddr = ":514"
	}

	setSyslogStatus(&syslogUDPStatus, udpAddr, "starting")
	setSyslogStatus(&syslogTCPStatus, tcpAddr, "starting")
	go listenUDP(udpAddr)
	go listenTCP(tcpAddr)
}

// ── UDP receiver ──────────────────────────────────────────────────────────────

func listenUDP(addr string) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		setSyslogStatus(&syslogUDPStatus, addr, "unavailable")
		slog.Error("syslog: UDP bind failed (try SYSLOG_UDP_ADDR=:5514 if non-root)", "addr", addr, "err", err)
		return
	}
	defer conn.Close()
	setSyslogStatus(&syslogUDPStatus, conn.LocalAddr().String(), "listening")
	slog.Info("syslog: UDP receiver listening", "addr", addr)

	buf := make([]byte, 65536)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}
		srcIP := extractIP(src.String())
		msg := string(buf[:n])
		go dispatchSyslogMessage(msg, srcIP)
	}
}

// ── TCP receiver ──────────────────────────────────────────────────────────────

func listenTCP(addr string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		setSyslogStatus(&syslogTCPStatus, addr, "unavailable")
		slog.Error("syslog: TCP bind failed (try SYSLOG_TCP_ADDR=:5514 if non-root)", "addr", addr, "err", err)
		return
	}
	defer ln.Close()
	setSyslogStatus(&syslogTCPStatus, ln.Addr().String(), "listening")
	slog.Info("syslog: TCP receiver listening", "addr", addr)

	for {
		conn, err := ln.Accept()
		if err != nil {
			continue
		}
		go handleTCPConn(conn)
	}
}

func handleTCPConn(conn net.Conn) {
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Minute)); err != nil {
		return
	}
	srcIP := extractIP(conn.RemoteAddr().String())

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 65536), 65536)
	for scanner.Scan() {
		if line := scanner.Text(); line != "" {
			dispatchSyslogMessage(line, srcIP)
		}
	}
}

// ── Dispatch ──────────────────────────────────────────────────────────────────

func dispatchSyslogMessage(raw, srcIP string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	src, err := repositories.GetLogSourceByIP(ctx, srcIP)
	if err != nil {
		slog.Error("syslog: looking up source", "err", err)
		return
	}
	if src == nil {
		// Unregistered source — drop silently. Operators must register devices
		// under Settings → Log Sources before traffic is accepted.
		return
	}
	log := models.Log{
		AgentID:     *src.AgentID,
		TenantID:    src.TenantID,
		LogSource:   src.Name,
		LogMessage:  raw,
		CollectedAt: time.Now(),
	}

	if err := SaveSourceLogs(ctx, src.ID, []models.Log{log}); err != nil && !errors.Is(err, repositories.ErrLogSourceUnavailable) {
		slog.Error("syslog: save error", "source", src.Name, "err", err)
	}
}

// extractIP strips the port from "host:port" strings returned by net.Addr.
func extractIP(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
