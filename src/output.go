package main

import (
	"fmt"
	"os"
	"time"
)

// output.go centralises every message printed to the terminal.
//
// Colours are emitted as raw ANSI escape codes so that fedspray keeps a
// zero-dependency build. Colour is disabled automatically when stdout is not a
// terminal (e.g. output redirected to a file) or when the NO_COLOR environment
// variable is set (see https://no-color.org).

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
	ansiWhite  = "\033[37m"
)

// colorEnabled is resolved once at startup. It stays false when the user opted
// out via NO_COLOR or when stdout is not an interactive terminal.
var colorEnabled = shouldUseColor()

func shouldUseColor() bool {
	if _, noColor := os.LookupEnv("NO_COLOR"); noColor {
		return false
	}
	info, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	// A character device is a real terminal; a pipe/regular file is not.
	return info.Mode()&os.ModeCharDevice != 0
}

// colorize wraps text in an ANSI colour (and optional bold) when colour is on.
func colorize(color string, bold bool, text string) string {
	if !colorEnabled {
		return text
	}
	prefix := color
	if bold {
		prefix = ansiBold + color
	}
	return prefix + text + ansiReset
}

// statusColor maps an HTTP status code to a colour by class:
// 2xx green, 3xx yellow, everything else red.
func statusColor(code int) string {
	switch {
	case code >= 200 && code < 300:
		return ansiGreen
	case code >= 300 && code < 400:
		return ansiYellow
	default:
		return ansiRed
	}
}

// now returns the current HH:MM timestamp used in progress lines.
func now() string { return time.Now().Format("15:04") }

// The helpers below give each message type a single, consistent style.

func printInfo(format string, a ...any) { // green "[+]" lines
	fmt.Println(colorize(ansiGreen, false, "[+] "+fmt.Sprintf(format, a...)))
}

func printWarn(format string, a ...any) { // yellow "[!]" lines (bold)
	fmt.Println(colorize(ansiYellow, true, "[!] "+fmt.Sprintf(format, a...)))
}

func printError(format string, a ...any) { // red "[!]" lines
	fmt.Println(colorize(ansiRed, false, "[!] "+fmt.Sprintf(format, a...)))
}

func printTor(format string, a ...any) { // cyan Tor/IP lines
	fmt.Println(colorize(ansiCyan, false, "[+] "+fmt.Sprintf(format, a...)))
}

func printSuccess(format string, a ...any) { // bold green credential hit
	fmt.Println(colorize(ansiGreen, true, fmt.Sprintf(format, a...)))
}

func printFailure(format string, a ...any) { // red failed-credential line
	fmt.Println(colorize(ansiRed, false, fmt.Sprintf(format, a...)))
}

func printPlain(format string, a ...any) { // uncoloured progress line
	fmt.Println(fmt.Sprintf(format, a...))
}
