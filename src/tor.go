package main

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// tor.go drives IP rotation through a local Tor daemon.
//
// Two Tor interfaces are involved:
//   - the SOCKS port (9050), through which all spray traffic is routed;
//   - the control port (9051), to which we send SIGNAL NEWNYM to request a
//     fresh circuit (a new exit IP).
//
// Unlike a global-socket monkeypatch, Go routes traffic per client via a proxy
// URL, so the control-port connection on 127.0.0.1 stays direct automatically
// and never gets (wrongly) tunnelled through Tor.

const (
	torSocksAddr   = "127.0.0.1:9050" // Tor SOCKS proxy
	torControlAddr = "127.0.0.1:9051" // Tor control port
	newnymWait     = 5 * time.Second  // Tor rate-limits NEWNYM; give it a moment
)

// TorController talks to the Tor control port to rotate the exit IP.
type TorController struct {
	password string
}

// NewTorController returns a controller authenticating with the given
// control-port password.
func NewTorController(password string) *TorController {
	return &TorController{password: password}
}

// socksProxyURL is the proxy URL spray requests use while Tor is enabled.
func (t *TorController) socksProxyURL() *url.URL {
	u, _ := url.Parse("socks5://" + torSocksAddr)
	return u
}

// signalNewNym opens a short-lived control connection, authenticates, and asks
// Tor for a new circuit.
func (t *TorController) signalNewNym() error {
	conn, err := net.DialTimeout("tcp", torControlAddr, 10*time.Second)
	if err != nil {
		return fmt.Errorf("connect to Tor control port: %w", err)
	}
	defer conn.Close()
	reader := bufio.NewReader(conn)

	// AUTHENTICATE "<password>" then SIGNAL NEWNYM; Tor replies "250 OK" to each.
	if err := torCommand(conn, reader, fmt.Sprintf("AUTHENTICATE \"%s\"", t.password)); err != nil {
		return fmt.Errorf("Tor authentication failed: %w", err)
	}
	if err := torCommand(conn, reader, "SIGNAL NEWNYM"); err != nil {
		return fmt.Errorf("Tor NEWNYM failed: %w", err)
	}
	return nil
}

// torCommand sends one control command and verifies Tor replied with a 2xx code.
func torCommand(conn net.Conn, reader *bufio.Reader, cmd string) error {
	if _, err := conn.Write([]byte(cmd + "\r\n")); err != nil {
		return err
	}
	line, err := reader.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(line), "25") {
		return fmt.Errorf("unexpected Tor reply: %s", strings.TrimSpace(line))
	}
	return nil
}

// RotateIP requests a new circuit and returns the resulting exit IP. On any
// failure it returns an empty string and the error, leaving the caller to
// decide whether to continue.
func (t *TorController) RotateIP() (string, error) {
	if err := t.signalNewNym(); err != nil {
		return "", err
	}
	time.Sleep(newnymWait) // let the new circuit settle before using it
	return t.currentExitIP()
}

// currentExitIP fetches the visible public IP through the Tor SOCKS proxy.
func (t *TorController) currentExitIP() (string, error) {
	resp, err := doRequest("GET", "https://api.ipify.org", nil, "", t.socksProxyURL(), nil)
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(resp.body)
	if ip == "" || strings.Contains(ip, "Application Error") {
		return "", fmt.Errorf("could not determine exit IP")
	}
	return ip, nil
}
