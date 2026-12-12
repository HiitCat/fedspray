package main

import (
	"math/rand"
	"strings"

	"github.com/HiitCat/fedspray/data"
)

// useragents.go provides the pool of User-Agent strings. fedspray sends a
// randomly chosen one with every request so that a defender watching the logs
// does not see a single, obviously-automated client fingerprint.
//
// The list lives in the plain-text file data/user_agents.txt (one entry per
// line) and is embedded into the binary by the data package. This keeps
// fedspray a single self-contained executable while leaving the list trivial
// to edit: change the file and rebuild, no code change required.

// userAgents is the parsed pool, populated once at package initialisation.
var userAgents = parseUserAgents(data.UserAgentsRaw)

// parseUserAgents splits the embedded file into trimmed, non-empty lines,
// skipping blank lines and '#' comments so the list can be documented inline.
func parseUserAgents(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

// randomUserAgent returns a random User-Agent from the pool. It falls back to a
// sane default if the embedded list is somehow empty.
func randomUserAgent() string {
	if len(userAgents) == 0 {
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
			"(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
	}
	return userAgents[rand.Intn(len(userAgents))]
}
