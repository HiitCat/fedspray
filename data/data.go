// Package data holds fedspray's embedded data assets.
//
// go:embed can only embed files located within the embedding package's own
// directory (a pattern may not escape it with ".."). Keeping the data files and
// this tiny embedding shim together in data/ is what lets the assets live in a
// top-level data/ folder while the program sources stay under src/. The files
// are baked into the binary at build time, so fedspray remains a single
// self-contained executable.
package data

import _ "embed"

// UserAgentsRaw is the raw contents of user_agents.txt (one User-Agent per
// line). It is parsed by the main package into the random User-Agent pool.
//
//go:embed user_agents.txt
var UserAgentsRaw string
