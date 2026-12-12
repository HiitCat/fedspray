# fedspray

Low-and-slow password spraying tool for Microsoft **ADFS** and **Office 365**,
written in Go as a single zero-dependency binary.

fedspray finds an organisation's federated sign-in URL, then tests credentials
while trying to stay quiet: randomised delays, a rotating User-Agent per
request, and optional proxy or Tor IP rotation. Results are logged so a run
resumes without retesting pairs.

> ⚠️ **Authorised use only.** Use fedspray only for security assessments you are
> explicitly permitted to run. Testing credentials against systems you do not
> own or have written permission to test is illegal in most places.

fedspray builds on [`adfsbrute`](https://github.com/ricardojoserf/adfsbrute) by
Ricardo Ruiz: a modernised, up-to-date Go rewrite with additional features. See
[`NOTICE`](./NOTICE) for attribution and licensing.

## Build

Requires Go 1.21+. Sources live in [`src/`](./src).

```bash
go build -o fedspray ./src
```

Produces one static binary (`fedspray`) with the User-Agent list embedded, so it
runs anywhere with nothing else installed.

Cross-compile, e.g. for Windows:

```bash
GOOS=windows GOARCH=amd64 go build -o fedspray.exe ./src
```

Run the tests:

```bash
go test ./...
```

## Usage

```
fedspray -t TARGET [-u USER | -U USER_LIST] [-p PASS | -P PASS_LIST | -UP USERPASS_LIST]
                   [-m MIN] [-M MAX] [-r] [-n N] [-l LOGFILE]
                   [-pl PROXY_LIST] [-tp TOR_PASSWORD]
                   [-s] [-R] [-d]
```

Run with **only `-t`** (no credentials) to perform ADFS URL discovery and exit.

| Flag  | Description                                                        | Default     |
|-------|--------------------------------------------------------------------|-------------|
| `-t`  | Target domain (required). Example: `example.com`                   | none        |
| `-u`  | Single username                                                    | none        |
| `-U`  | File with a list of usernames                                      | none        |
| `-p`  | Single password                                                    | none        |
| `-P`  | File with a list of passwords                                      | none        |
| `-UP` | File of `username:password` lines (e.g. from a breach dump)        | none        |
| `-m`  | Minimum seconds to wait between attempts                           | `30`        |
| `-M`  | Maximum seconds to wait between attempts                           | `60`        |
| `-r`  | Randomise the order of credential pairs                            | `true`      |
| `-n`  | Number of attempts before rotating the IP (with `-pl` or `-tp`)    | `1`         |
| `-l`  | Log file for tested credentials                                    | `tested.txt`|
| `-pl` | File with a list of proxy URLs (one per line)                      | none        |
| `-tp` | Tor control-port password (rotate IP via Tor)                      | none        |
| `-s`  | Stop on the first valid credential                                 | `false`     |
| `-R`  | Retest pairs already in the log file (disable the resume filter)   | `false`     |
| `-d`  | Enable verbose debug tracing of every request                      | `false`     |

> `-u`/`-U` and `-p`/`-P` combine as a **cartesian product** (every user against
> every password). `-UP` tests **exact pairs** only.

### Examples

Discover the ADFS URL for a domain:

```bash
fedspray -t example.com
```

Spray one password against a list of users, 30 to 90 s apart, stop on first hit:

```bash
fedspray -t example.com -U users.txt -p 'Summer2025!' -m 30 -M 90 -s
```

Test exact credential pairs from a dump, through a proxy list, new IP each try:

```bash
fedspray -t example.com -UP userpass.txt -pl proxies.txt -n 1
```

Resume is automatic: re-running the same command skips pairs already in
`tested.txt`. Use `-R` to force a full retest.

## How it works

1. **Discovery.** fedspray queries Microsoft's `userrealm` endpoint for the
   target domain:
   - Customised (federated) sign-in page: follow the returned `AuthURL` to the
     real ADFS login URL and spray there.
   - Managed tenant (no custom page): fall back to the Microsoft Server
     **ActiveSync** endpoint.
   - Anything else: the target probably is not an Office 365 tenant, so stop.
2. **Spraying.** For each pair, wait a random number of seconds, optionally
   rotate the source IP, send the login request, and classify the result.
3. **Logging.** Every attempt is written to the log file, so an interrupted run
   resumes without retesting pairs.

### How a result is judged

| Endpoint   | Valid credentials                            | Invalid credentials                         |
|------------|----------------------------------------------|---------------------------------------------|
| ADFS       | login POST is redirected **and** ends on 200 | login page re-displayed (200, no redirect)  |
| ActiveSync | HTTP **200** or **505**                      | any other status                            |

A response that looks like a **WAF rejection** (HTTP 403, or a redirect through
a `/deny` path, e.g. F5 BIG-IP ASM) is treated as indeterminate. The WAF blocked
the source IP, so ADFS never judged the credentials. These are logged as
`WAF_BLOCKED`, never as valid, which avoids false positives. If Tor is enabled,
fedspray rotates to a fresh exit IP and retries the same pair.

## Rotating IPs

### Proxy list (`-pl`)

Provide a file of proxy URLs, one per line. `http://`, `https://` and `socks5://`
are supported:

```
http://10.0.0.1:8080
socks5://10.0.0.2:1080
```

fedspray switches proxy every `-n` attempts.

### Tor (`-tp`)

fedspray routes traffic through Tor's SOCKS proxy (`127.0.0.1:9050`) and asks
the control port (`127.0.0.1:9051`) for a new circuit every `-n` attempts.

Enable the control port with a password in your `torrc`:

```
ControlPort 9051
HashedControlPassword 16:...     # output of: tor --hash-password 'yourpassword'
```

Then run:

```bash
fedspray -t example.com -U users.txt -p 'Winter2025!' -tp 'yourpassword' -n 1
```

## Log file format

One line per attempt:

```
username:password,STATUS,HH:MM:SS,source_ip
```

`STATUS` is one of:

| Status        | Meaning                                                      |
|---------------|--------------------------------------------------------------|
| `CORRECT`     | Valid credentials.                                           |
| `FAILED`      | Invalid credentials.                                         |
| `WAF_BLOCKED` | Indeterminate: the source IP was blocked. Retest later.      |
| `UNKNOWN`     | Unexpected response; logged for manual review, not judged.   |

Colour output is on for interactive terminals and off when piped to a file or
when `NO_COLOR` is set.

## Project layout

Program sources are under `src/`; embedded data assets are under `data/`:

| File                 | Responsibility                                           |
|----------------------|----------------------------------------------------------|
| `src/main.go`        | CLI entry point and run orchestration                    |
| `src/config.go`      | Flags, credential-list building, resume filter, logging  |
| `src/discovery.go`   | `userrealm` discovery to ADFS / ActiveSync endpoint      |
| `src/sprayer.go`     | Shared run state and the main attempt loop               |
| `src/adfs.go`        | ADFS spray + WAF-rejection handling                      |
| `src/activesync.go`  | ActiveSync spray                                         |
| `src/tor.go`         | Tor control-port IP rotation                             |
| `src/httpclient.go`  | HTTP client, redirect recording, debug tracing           |
| `src/useragents.go`  | Random User-Agent pool (parses the embedded list)        |
| `src/output.go`      | Coloured terminal output helpers                         |
| `src/logic_test.go`  | Unit tests for the credential-decision logic             |
| `data/data.go`       | Embeds the data assets into the binary                   |
| `data/user_agents.txt`| The User-Agent pool (edit and rebuild to change it)     |

## Credits

Based on the original Python tool `adfsbrute` by **Ricardo Ruiz**
(`ricardojoserf`). fedspray is a modernised, feature-extended Go rewrite; see
[`NOTICE`](./NOTICE).
