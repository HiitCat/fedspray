package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

// httpclient.go builds the HTTP clients used to talk to ADFS / ActiveSync and
// provides the shared request helper plus the debug tracer.
//
// Two behaviours matter for correctly judging a credential:
//   - TLS verification is disabled (targets often sit behind self-signed or
//     intercepting proxies during an engagement).
//   - Redirects are followed, and the resolved target of each hop is recorded,
//     because "a redirect happened" is exactly how an ADFS login success is
//     distinguished from a failure (see adfs.go).

const maxRedirects = 10

// bodyPreviewLimit caps how much response body the debug tracer prints.
const bodyPreviewLimit = 500

// newCookieJar returns a fresh cookie jar, used by the ActiveSync flow which
// needs to carry cookies across its two requests (a "session").
func newCookieJar() http.CookieJar {
	jar, _ := cookiejar.New(nil)
	return jar
}

// newClient builds an *http.Client for a single request (or ActiveSync
// session). A client is cheap and we sleep tens of seconds between attempts, so
// building one per attempt keeps proxy/redirect state cleanly isolated.
//
// The returned recordRedirects slice is filled, in order, with the resolved
// target URL of every redirect the client follows.
func newClient(proxy *url.URL, jar http.CookieJar) (client *http.Client, recordRedirects *[]*url.URL) {
	redirects := make([]*url.URL, 0, 4)

	transport := &http.Transport{
		// Skip TLS verification: engagement targets frequently use
		// self-signed certs or sit behind an intercepting proxy.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	if proxy != nil {
		// Supports http://, https:// and socks5:// proxy URLs.
		transport.Proxy = http.ProxyURL(proxy)
	}

	client = &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return http.ErrUseLastResponse // stop, keep the last response
			}
			// req.URL is the Location header already resolved against the
			// previous request's URL, which is what we need for the WAF check.
			redirects = append(redirects, req.URL)
			return nil
		},
	}
	return client, &redirects
}

// httpResponse bundles everything the callers need from one request so the
// response body is read and closed in exactly one place.
type httpResponse struct {
	statusCode int
	status     string        // e.g. "200 OK"
	body       string        // full decoded body
	headers    http.Header   // final response headers
	redirects  []*url.URL    // resolved redirect targets, in order
	elapsed    time.Duration // round-trip time
}

// doRequest performs one HTTP request and returns a fully-read httpResponse.
// The body is read and the connection closed before returning, so callers never
// deal with resource cleanup.
func doRequest(method, rawURL string, headers map[string]string, body string, proxy *url.URL, jar http.CookieJar) (*httpResponse, error) {
	var bodyReader io.Reader
	if body != "" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	client, recorded := newClient(proxy, jar)
	start := time.Now()
	resp, err := client.Do(req)
	elapsed := time.Since(start)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	return &httpResponse{
		statusCode: resp.StatusCode,
		status:     resp.Status,
		body:       string(raw),
		headers:    resp.Header,
		redirects:  *recorded,
		elapsed:    elapsed,
	}, nil
}

// debugRequest prints an enriched trace of a single HTTP interaction, but only
// when debug mode is enabled. It mirrors the original tool's verbose output:
// label, method+URL, proxy, request headers/body, response status, redirect
// chain, response headers, a body preview, any error, and the elapsed time.
func debugRequest(cfg *Config, label, method, rawURL string, headers map[string]string, body string, resp *httpResponse, reqErr error, proxy *url.URL) {
	if !cfg.Debug {
		return
	}
	d := colorize(ansiCyan, false, "[DEBUG]")
	fmt.Println()
	fmt.Printf("%s ==== %s | %s\n", d, time.Now().Format("15:04:05"), colorize("", true, label))
	fmt.Printf("%s | Request : %s %s\n", d, method, rawURL)
	if proxy != nil {
		fmt.Printf("%s | Proxy   : %s\n", d, proxy.String())
	}
	if len(headers) > 0 {
		fmt.Printf("%s |- Request headers:\n", d)
		for k, v := range headers {
			fmt.Printf("%s |      %s: %s\n", d, k, v)
		}
	}
	if body != "" {
		fmt.Printf("%s |- Request body: %s\n", d, body)
	}
	if reqErr != nil {
		fmt.Printf("%s |- %s\n", d, colorize(ansiRed, true, fmt.Sprintf("ERROR     : %v", reqErr)))
	}
	if resp != nil {
		fmt.Printf("%s |- Response  : HTTP %s\n", d, colorize(statusColor(resp.statusCode), true, resp.status))
		if len(resp.redirects) > 0 {
			fmt.Printf("%s |- Redirect chain:\n", d)
			for _, u := range resp.redirects {
				fmt.Printf("%s |      -> %s\n", d, colorize(ansiYellow, false, u.String()))
			}
		}
		if len(resp.headers) > 0 {
			fmt.Printf("%s |- Response headers:\n", d)
			for k, v := range resp.headers {
				fmt.Printf("%s |      %s: %s\n", d, k, strings.Join(v, ", "))
			}
		}
		if preview := strings.TrimSpace(resp.body); preview != "" {
			if len(preview) > bodyPreviewLimit {
				preview = preview[:bodyPreviewLimit] + " ... [truncated]"
			}
			fmt.Printf("%s |- Response body (preview):\n", d)
			for _, line := range strings.Split(preview, "\n") {
				fmt.Printf("%s |      %s\n", d, line)
			}
		}
		fmt.Printf("%s | Elapsed : %s\n", d, colorize(ansiCyan, false, fmt.Sprintf("%.2f s", resp.elapsed.Seconds())))
	}
}
