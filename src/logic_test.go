package main

import (
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

// logic_test.go covers the pure decision logic that determines whether a
// credential counts as valid, blocked, or already tested. These are the parts
// where a bug would silently produce wrong results, so they are worth locking
// down with tests. Run with: go test ./...

func TestOriginHeader(t *testing.T) {
	cases := map[string]string{
		"https://sts.example.com/adfs/ls/?a=b": "https://sts.example.com",
		"https://login.example.com/path":       "https://login.example.com",
		"not a url":                            "not a url", // falls back to input
	}
	for in, want := range cases {
		if got := originHeader(in); got != want {
			t.Errorf("originHeader(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsWAFBlocked(t *testing.T) {
	denyURL, _ := url.Parse("https://sts.example.com/deny")
	okURL, _ := url.Parse("https://sts.example.com/adfs/ls")

	cases := []struct {
		name string
		resp *httpResponse
		want bool
	}{
		{"403 is blocked", &httpResponse{statusCode: 403}, true},
		{"redirect to /deny is blocked", &httpResponse{statusCode: 302, redirects: []*url.URL{denyURL}}, true},
		{"normal redirect is not blocked", &httpResponse{statusCode: 200, redirects: []*url.URL{okURL}}, false},
		{"plain 200 is not blocked", &httpResponse{statusCode: 200}, false},
	}
	for _, c := range cases {
		if got := isWAFBlocked(c.resp); got != c.want {
			t.Errorf("%s: isWAFBlocked = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestParseUserAgents(t *testing.T) {
	raw := "UA one\n\n  UA two  \nUA three\n"
	got := parseUserAgents(raw)
	want := []string{"UA one", "UA two", "UA three"}
	if len(got) != len(want) {
		t.Fatalf("parseUserAgents returned %d entries, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestEmbeddedUserAgentsLoaded(t *testing.T) {
	if len(userAgents) == 0 {
		t.Fatal("embedded user_agents.txt produced an empty pool")
	}
}

func TestBuildPairsUserPassList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "creds.txt")
	// Note the password containing a ':' to confirm SplitN keeps it intact.
	os.WriteFile(path, []byte("alice:pass1\nbob:p:a:ss\n\n"), 0o644)

	pairs, nUsers, nPass, err := buildPairs(&Config{UserPassList: path})
	if err != nil {
		t.Fatal(err)
	}
	if len(pairs) != 2 {
		t.Fatalf("got %d pairs, want 2", len(pairs))
	}
	if pairs[1].User != "bob" || pairs[1].Password != "p:a:ss" {
		t.Errorf("colon in password not preserved: %+v", pairs[1])
	}
	if nUsers != 2 || nPass != 2 {
		t.Errorf("counts: users=%d passwords=%d, want 2/2", nUsers, nPass)
	}
}

func TestBuildPairsCartesian(t *testing.T) {
	pairs, nUsers, nPass, err := buildPairs(&Config{User: "u", Password: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if len(pairs) != 1 || nUsers != 1 || nPass != 1 {
		t.Errorf("single user x single password should yield 1 pair, got %d", len(pairs))
	}
}

func TestFilterTested(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "tested.txt")
	os.WriteFile(logFile, []byte("alice:pass1,FAILED,10:00:00,direct\nbob:pass2,CORRECT,10:01:00,1.2.3.4\n"), 0o644)

	pairs := []Credential{
		{"alice", "pass1"}, // already tested -> dropped
		{"alice", "pass2"}, // new -> kept
		{"bob", "pass2"},   // already tested -> dropped
	}
	got := filterTested(pairs, logFile)
	if len(got) != 1 || got[0] != (Credential{"alice", "pass2"}) {
		t.Errorf("filterTested = %+v, want [{alice pass2}]", got)
	}
}
