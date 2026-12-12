![Laravel Go Scanner Guard](banners/laravel-go-scanner-guard.png)

# Laravel Go Scanner Guard

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-scanner-guard?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-scanner-guard/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-scanner-guard/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-scanner-guard/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-scanner-guard?style=flat-square)](LICENSE.md)

Scanner and bot protection for [Laravel for Go](https://go.laravel.com). A global middleware that:

- rejects IPs and CIDR ranges on a blocklist (IPv4 and IPv6), and lets an ignore list through untouched;
- bans an IP that probes scanner paths (`wp-login*`, `.env*`, `*.git/config`, ...), sends a blocked user agent, comes from a blocked ASN or floods the app with 404s;
- answers banned IPs with a plain 404, so a scanner can't tell "banned" from "not here";
- escalates repeat offenders (1 day → 7 days → 30 days ...), opt-in.

Bans are rows in `scanner_guard_bans` (the IP only as a salted hash, unless you turn on `StoreDetails`), cached for the fast path. Around them:

- denylist sinks: push the blocked IPs to the web server, CDN or WAF so they stop before the app (sink modules below);
- daily stats that outlive the ban rows, and pruning;
- optional IP reputation of each new ban and AbuseIPDB reports, via [laravel-go-ip-reputation](https://github.com/jeffersongoncalves/laravel-go-ip-reputation);
- runtime block/ignore entries in the database, next to the config lists;
- the central-app endpoints for scanner-guard-agent and satellite apps: forwarded bans, the signed denylist pull (with agent rules, nginx rules, diagnoses, fleet offenses and update requests), heartbeats, events and diagnosis reports; fleet-wide thresholds;
- the fleet inventory: server snapshots normalized into services, sites, containers, dependencies and findings, with change and finding history, mutes, alert webhooks and the topology map.

Go port of [jeffersongoncalves/laravel-scanner-guard](https://github.com/jeffersongoncalves/laravel-scanner-guard), Not ported yet:

- the `http` and `cache` drivers: this app as a satellite, forwarding bans to a central app and pulling its denylist (the central side is here);
- the reputation early ban;
- the import, ban-report, whois and backfill-hosts commands.

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-scanner-guard
```

```go
import (
	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
	vf "github.com/jeffersongoncalves/laravel-go-visitor-fingerprint"
)

laravel.Options{
	Packages: []laravel.Package{
		vf.New(), // IP hashing (and the ASN, for ASNBlocklist)
		sg.New(),
	},
}
```

The package registers the migration (`scanner_guard_bans`, `scanner_guard_ban_daily_stats`, `scanner_guard_blocklist`), the middleware (global, so it also sees requests that match no route), the commands and their schedule. Run `laravel migrate`.

Behind a proxy or a CDN, set the app's trusted proxies, or every visitor has the proxy's IP and one ban blocks everyone.

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `SCANNER_GUARD_ENABLED` | `true` | Master switch of the middleware |
| `SCANNER_GUARD_BAN_THRESHOLD` | `3` | Scanner-path hits that ban |
| `SCANNER_GUARD_BAN_WINDOW` | `300` | Seconds the hits are counted in |
| `SCANNER_GUARD_BAN_DURATION` | `86400` | Seconds a ban lasts (without escalation) |
| `SCANNER_GUARD_ESCALATION_LOOKBACK_DAYS` | `365` | How far back an earlier ban counts as an offense |
| `SCANNER_GUARD_NOT_FOUND_THRESHOLD` | — | 404s that ban (off when unset). Keep it high, e.g. 20 |
| `SCANNER_GUARD_NOT_FOUND_WINDOW` | `60` | Seconds the 404s are counted in |
| `SCANNER_GUARD_BLOCK_EMPTY_USER_AGENT` | `false` | Reject a missing or blank user agent |
| `SCANNER_GUARD_USER_AGENT_ACTION` | `ban` | `ban` or `reject` |
| `SCANNER_GUARD_STORE_DETAILS` | `false` | Keep the IP and the path on each ban, encrypted with `APP_KEY` |
| `SCANNER_GUARD_STORE` | default store | Cache store for counters and the fast path. Several servers: use a shared one (redis) |
| `SCANNER_GUARD_NEGATIVE_CACHE_TTL` | `60` | Seconds a "not banned" answer is cached (0 = off) |
| `SCANNER_GUARD_RESPONSE_STATUS` | `404` | Status of a rejected request |
| `SCANNER_GUARD_SYNC_ON_BAN` | `true` | Sync the sinks after each new ban |
| `SCANNER_GUARD_RETENTION_DAYS` | `90` | Days expired ban rows are kept at most |
| `SCANNER_GUARD_PURGE_EXPIRED_AFTER_DAYS` | `0` (`-1` = none, the default with `STORE_DETAILS`) | Days after expiring that a ban row is deleted |
| `SCANNER_GUARD_AUTO_PRUNE` | `true` | Schedule aggregate-and-prune daily |
| `SCANNER_GUARD_REPUTATION_CHECK` | `false` | Keep each new ban's reputation verdict |
| `SCANNER_GUARD_REPUTATION_REPORT` | `false` | Report bans to AbuseIPDB |
| `SCANNER_GUARD_REPUTATION_DRIVER` | ip-reputation's | Provider for the check |
| `SCANNER_GUARD_HTTP_SERVER_ENABLED` | `false` | Add the agent and satellite endpoints |
| `SCANNER_GUARD_HTTP_SERVER_PATH` | `scanner-guard/bans` | Where they live |
| `SCANNER_GUARD_HTTP_SECRET` | | Shared HMAC secret (`Config.Secrets`: one per source) |
| `SCANNER_GUARD_HTTP_TOLERANCE` | `300` | Seconds a request timestamp may drift |
| `SCANNER_GUARD_SNAPSHOT_RETENTION_DAYS` | `7` | Days raw snapshots are kept (each server's newest always) |
| `SCANNER_GUARD_FINDINGS_WEBHOOK` | | Discord/Slack incoming webhook for new critical/high findings |

Lists live in `Config`; set them in code, after the env is read:

```go
sg.New(func(cfg *sg.Config) {
	cfg.ScannerPaths = append(cfg.ScannerPaths, "my-old-admin/*")
	cfg.IPBlocklist = []string{"185.177.72.0/24"}
	cfg.IPIgnore = []string{"203.0.113.10"}                   // your own (ranges wider than /8 or /16 are ignored)
	cfg.UserAgentBlocklist.Patterns = []string{"zgrab*", "*masscan*"}
	cfg.ASNBlocklist = []string{"AS16276"}                    // needs a geo driver with ASNs (ip_api)
	cfg.Escalation = []time.Duration{24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour} // last repeats
})
```

Patterns are fnmatch-style (`*`, `?`), case-insensitive; a path is matched without its leading slash. `[classes]` aren't supported.

## Usage

The middleware does the work. In order: ignored IP → pass; blocked IP → reject; banned → reject; blocked user agent → (ban and) reject; blocked ASN → ban and reject; scanner path → count, ban at the threshold; otherwise the app answers, and its 404s count toward the flood rule.

```go
g := sg.From(r)
ban, err := g.Ban(r, sg.BanRequest{IP: "203.0.113.9", Reason: "manual", MatchedValue: "abuse report", Duration: time.Hour})
// ban is nil when the IP is ignored or already being banned
g.Unban(r, "203.0.113.9")
g.Block(r, sg.KindIP, "198.51.100.0/24", "botnet") // runtime blocklist (also: KindUserAgent, KindIgnore)
bans, err := g.ActiveBans(r)
```

```bash
laravel scanner-guard:ban --duration=3600 203.0.113.9
laravel scanner-guard:unban 203.0.113.9
laravel scanner-guard:sync-denylist          # also every minute, when there are sinks
laravel scanner-guard:aggregate-and-prune    # also daily; --rebuild recounts the days
```

### Denylist sinks

A sink blocks before the app. It gets the full list every time: valid static `IPBlocklist` entries first (reason `static`, no expiry), then one entry per banned IP with its latest expiry. Bans whose raw IP is gone (evicted from the cache, no `StoreDetails`) or that are now ignored are left out.

Sink modules are packages of their own (they read their env vars) that you also hand to `Config.Sinks`:

```go
nginx := sgnginx.New()
laravel.Options{
	Packages: []laravel.Package{
		vf.New(),
		sg.New(func(cfg *sg.Config) { cfg.Sinks = append(cfg.Sinks, nginx) }),
		nginx,
	},
}
```

To write your own, implement `DenylistSink`:

```go
type MySink struct{}

func (MySink) Name() string { return "my-sink" }

func (MySink) Sync(ctx context.Context, entries []sg.DenylistEntry) error {
	// replace the whole blocked set with entries
	return nil
}
```

Syncs share a cache lock, so they never overlap; a failing sink is logged and the command exits with an error, the other sinks still run.

A sink that writes a config file can use `sg.SyncFile(path, contents, reloadCommand)`: it writes only when the content changed (temp file + rename), runs the reload command, and retries a failed reload on the next sync. `sg.Comment(entry)` gives the `# reason, expires ...` line.

### Fleet (central app)

With `SCANNER_GUARD_HTTP_SERVER_ENABLED`, agents and satellite apps call `/scanner-guard/bans`:

| Route | |
|---|---|
| `POST /` | A forwarded ban, stored like a local one with the sender's expiry, source, host and evidence |
| `GET /` | The denylist (`X-Source`, signed over timestamp + source); the response is signed too |
| `POST /heartbeat` | Agent status, matches per rule (hourly metrics) and hits per rule and IP (fleet thresholds) |
| `POST /events` | A report rule's event; `AgentEventRecorded` is dispatched, `FirstSeen` marks a new one |
| `POST /diagnostics` | The report of a diagnosis asked with `RequestDiagnosis` |
| `POST /snapshots` | A full server snapshot (agent 2.13.0+), 202; normalized by the `NormalizeSnapshot` job |

Every POST is signed with `X-Timestamp` and `X-Signature` = hex HMAC-SHA256 of timestamp + body (`sg.Sign`) with the source's secret: a stale timestamp or a wrong signature is 403, a signature seen before is 409.

```go
g := sg.From(ctx)
cfg.FleetRules = map[string]sg.FleetRule{"bad_request": {Threshold: 5, Window: time.Hour}} // in New
g.RequestAgentUpdate(ctx, []string{"web-1"}, "2.20.0")
g.RequestDiagnosis(ctx, "203.0.113.9", []string{"web-1", "web-2"}, 30, "admin")
g.BansByHost(ctx, 30, 20)
```

`AgentRule` rows override an agent rule's threshold, window and ban steps (`"10m"`, `"1d, 7d"`); `AgentNginxRule` rows turn the agent's optional nginx rules (`NginxRuleNames`) on, except for some sources. Both reach the agents with their next pull.

### Inventory

Each snapshot replaces its server's whole state (`AgentIP`, `AgentService`, `AgentSystem`, `AgentContainer`, `AgentDependency`, `AgentFinding`); an older one than the server's newest is refused (422). Between two snapshots, each service version, site stack, alias and container image that showed up, changed or went away is an `AgentInventoryChange` row; each finding gets an `AgentFindingHistory` row, and a new one (after the first snapshot) dispatches `AgentFindingOpened` and posts to the webhook. Dependencies point at the server owning their IP (loopback is the server itself; `Config.PublicIPs` and the agent's `public_ips` count).

Findings you live with: `Config.IgnoreFindings` (`{"*": {"eol-os:*"}}`) or `FindingMute` rows (source or `*`, pattern, reason, expiry).

The map is `g.Topology(ctx, group, tag)`, or as JSON with `sg.TopologyHandler`. It holds the layout of your infrastructure, so the package doesn't register it: mount it behind your auth.

```go
route.Get("/scanner-guard/topology", sg.TopologyHandler).Middleware(auth)
```

### IP reputation

Install `laravel-go-ip-reputation` (and its API keys), then turn on `SCANNER_GUARD_REPUTATION_CHECK` and/or `SCANNER_GUARD_REPUTATION_REPORT`. After each new ban, in the background, the verdict lands in the ban's `reputation` (`malicious`, `suspicious`, `clean`) and `reputation_details` columns, and the ban is reported to AbuseIPDB with the categories of its reason (`ReputationConfig.Categories`). The comment, public, is the reason and the path or the match: never personal data. A full quota skips the check (the PHP package retries it later).

## Errors

Methods return an `error`: a cache or database failure, or an invalid IP given to `Ban`. In the middleware such an error fails the request, as in the PHP package. The visitor-fingerprint package must be installed (`HashIP` uses it).

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
