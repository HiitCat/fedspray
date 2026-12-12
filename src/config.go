package main

import (
	"flag"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"time"
)

// config.go owns the command-line interface, the resulting Config, and the
// building / filtering of the credential pairs to test.

// Credential is a single username/password pair to test.
type Credential struct {
	User     string
	Password string
}

// Config holds every runtime option, resolved from the command line.
type Config struct {
	Target string // target domain, e.g. "example.com"

	User         string // single username (-u)
	UserList     string // file of usernames (-U)
	Password     string // single password (-p)
	PasswordList string // file of passwords (-P)
	UserPassList string // file of "user:password" lines (-UP)

	MinTime int // minimum delay between attempts, seconds (-m)
	MaxTime int // maximum delay between attempts, seconds (-M)

	Randomize           bool // shuffle the pair order (-r)
	NumberRequestsPerIP int  // attempts between IP rotations (-n)
	LogFile             string
	Debug               bool
	StopOnSuccess       bool // stop at the first valid credential (-s)
	Retest              bool // ignore the resume filter (-R)

	ProxyList   string // file of proxy URLs (-pl)
	TorPassword string // Tor control-port password (-tp)
}

// hasCredentials reports whether the user supplied enough to actually spray.
// Without it, fedspray only performs ADFS URL discovery and exits.
func (c *Config) hasCredentials() bool {
	haveUser := c.User != "" || c.UserList != "" || c.UserPassList != ""
	havePass := c.Password != "" || c.PasswordList != "" || c.UserPassList != ""
	return haveUser && havePass
}

// parseFlags defines and parses the command line. Each option has a short name
// (mirroring the original tool) and a long name, so both "-t example.com" and
// "-target example.com" work. The small helpers below register every alias of a
// flag against the same destination variable.
func parseFlags() *Config {
	c := &Config{}

	// strVar / intVar / boolVar bind one destination to several flag names.
	strVar := func(p *string, def, usage string, names ...string) {
		for _, n := range names {
			flag.StringVar(p, n, def, usage)
		}
	}
	intVar := func(p *int, def int, usage string, names ...string) {
		for _, n := range names {
			flag.IntVar(p, n, def, usage)
		}
	}
	boolVar := func(p *bool, def bool, usage string, names ...string) {
		for _, n := range names {
			flag.BoolVar(p, n, def, usage)
		}
	}

	strVar(&c.Target, "", "Target domain (required). Example: example.com", "t", "target")
	strVar(&c.User, "", "Single username", "u", "user")
	strVar(&c.UserList, "", "File with a list of usernames", "U", "user-list")
	strVar(&c.Password, "", "Single password", "p", "password")
	strVar(&c.PasswordList, "", "File with a list of passwords", "P", "password-list")
	strVar(&c.UserPassList, "", "File with 'username:password' lines", "UP", "userpass-list")
	intVar(&c.MinTime, 30, "Minimum seconds to wait between attempts", "m", "min-time")
	intVar(&c.MaxTime, 60, "Maximum seconds to wait between attempts", "M", "max-time")
	boolVar(&c.Randomize, true, "Randomize the order of credential pairs", "r", "randomize")
	intVar(&c.NumberRequestsPerIP, 1, "Number of attempts before rotating the IP", "n", "requests-per-ip")
	strVar(&c.LogFile, "tested.txt", "Log file for tested credentials", "l", "logfile")
	boolVar(&c.Debug, false, "Enable debug tracing", "d", "debug")
	boolVar(&c.StopOnSuccess, false, "Stop on the first valid credential", "s", "stop-on-success")
	boolVar(&c.Retest, false, "Retest pairs already present in the log file", "R", "retest")
	strVar(&c.ProxyList, "", "File with a list of proxy URLs", "pl", "proxy-list")
	strVar(&c.TorPassword, "", "Tor control-port password (rotate IP via Tor)", "tp", "tor-password")

	flag.Parse()
	return c
}

// loadLines reads a file and returns its non-empty, trimmed lines.
func loadLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

// buildPairs produces the full list of credential pairs to test, along with the
// distinct user and password counts (for the summary banner).
//
// Two input modes:
//   - a "user:password" list (-UP): each line is one exact pair;
//   - users x passwords (-u/-U and -p/-P): the cartesian product of both sets.
func buildPairs(c *Config) (pairs []Credential, nUsers, nPasswords int, err error) {
	if c.UserPassList != "" {
		lines, lerr := loadLines(c.UserPassList)
		if lerr != nil {
			return nil, 0, 0, lerr
		}
		userSet := map[string]struct{}{}
		passSet := map[string]struct{}{}
		for _, line := range lines {
			// SplitN with limit 2 keeps any ':' inside the password intact.
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 {
				continue // skip malformed lines rather than crash
			}
			pairs = append(pairs, Credential{User: parts[0], Password: parts[1]})
			userSet[parts[0]] = struct{}{}
			passSet[parts[1]] = struct{}{}
		}
		return pairs, len(userSet), len(passSet), nil
	}

	// Cartesian-product mode.
	users, err := resolveSet(c.User, c.UserList)
	if err != nil {
		return nil, 0, 0, err
	}
	passwords, err := resolveSet(c.Password, c.PasswordList)
	if err != nil {
		return nil, 0, 0, err
	}
	for _, u := range users {
		for _, p := range passwords {
			pairs = append(pairs, Credential{User: u, Password: p})
		}
	}
	return pairs, len(users), len(passwords), nil
}

// resolveSet returns either the single value or the lines of the list file.
func resolveSet(single, listPath string) ([]string, error) {
	if single != "" {
		return []string{single}, nil
	}
	return loadLines(listPath)
}

// filterTested drops pairs already present in the log file so an interrupted
// run resumes where it left off. Only the "user:password" key is compared; the
// recorded status is ignored (any previously tested pair is skipped).
func filterTested(pairs []Credential, logFile string) []Credential {
	data, err := os.ReadFile(logFile)
	if err != nil {
		return pairs // no log yet: nothing to skip
	}
	tested := map[Credential]struct{}{}
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		// Line format: user:password,status,time,ip
		credField := strings.SplitN(line, ",", 2)[0]
		parts := strings.SplitN(credField, ":", 2)
		if len(parts) != 2 {
			continue
		}
		tested[Credential{User: parts[0], Password: parts[1]}] = struct{}{}
	}
	remaining := pairs[:0] // reuse backing array
	for _, p := range pairs {
		if _, seen := tested[p]; !seen {
			remaining = append(remaining, p)
		}
	}
	return remaining
}

// writeTested appends one result line to the log file.
// Format: user:password,status,HH:MM:SS,ip
func writeTested(logFile string, cred Credential, status, ip string) {
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		printError("Could not write to log file %q: %v", logFile, err)
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s:%s,%s,%s,%s\n", cred.User, cred.Password, status, time.Now().Format("15:04:05"), ip)
}

// shufflePairs randomises the order of the pairs in place.
func shufflePairs(pairs []Credential) {
	rand.Shuffle(len(pairs), func(i, j int) { pairs[i], pairs[j] = pairs[j], pairs[i] })
}
