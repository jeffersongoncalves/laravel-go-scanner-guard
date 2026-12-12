package scannerguard

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/model"
)

// FleetRule bans an IP once the agents together saw Threshold matching lines within Window.
type FleetRule struct {
	Threshold int64
	Window    time.Duration
}

// Agent is one server running scanner-guard-agent, keyed by its source name.
type Agent struct {
	ID               int64                        `json:"id"`
	Source           string                       `json:"source"`
	Group            *string                      `json:"group"` // set in the panel
	Tags             *db.JSON[[]string]           `json:"tags"`
	Version          *string                      `json:"version"`
	UpdateTo         *string                      `json:"update_to"`    // the release it is asked to run
	UpdateError      *string                      `json:"update_error"` // why its last update failed
	OS               *string                      `json:"os" db:"os"`
	Addresses        *db.JSON[[]string]           `json:"addresses"`
	PublicIP         *string                      `json:"public_ip" db:"public_ip"`
	EgressIP         *string                      `json:"egress_ip" db:"egress_ip"`
	Rules            *db.JSON[[]string]           `json:"rules"`
	ActiveBans       int64                        `json:"active_bans"`
	Hostname         *string                      `json:"hostname"`
	Role             *string                      `json:"role"`
	CPUCores         *int                         `json:"cpu_cores" db:"cpu_cores"`
	MemGB            *float64                     `json:"mem_gb" db:"mem_gb"`
	Metrics          *db.JSON[map[string]float64] `json:"metrics"`
	PublicIPs        *db.JSON[[]string]           `json:"public_ips" db:"public_ips"` // set in the panel, over Config.PublicIPs
	SnapshotInterval *int                         `json:"snapshot_interval"`
	SnapshotAt       *time.Time                   `json:"snapshot_at"`
	InventoryAt      *time.Time                   `json:"inventory_at"`
	StartedAt        *time.Time                   `json:"started_at"`
	LastSeenAt       time.Time                    `json:"last_seen_at"`
	CreatedAt        time.Time                    `json:"created_at"`
	UpdatedAt        time.Time                    `json:"updated_at"`
}

func (Agent) TableName() string { return "scanner_guard_agents" }

// IsUpdatePending reports an update asked of the agent that it doesn't run yet.
func (a Agent) IsUpdatePending() bool {
	return a.UpdateTo != nil && (a.Version == nil || compareVersions(*a.Version, *a.UpdateTo) < 0)
}

// AgentEvent is something an agent report rule saw (an accepted SSH login, say): news, not a ban.
type AgentEvent struct {
	ID          int64                       `json:"id"`
	Source      string                      `json:"source"`
	Rule        string                      `json:"rule"`
	IPHash      string                      `json:"ip_hash"`
	IP          *crypt.Encrypted[string]    `json:"-" db:"ip"` // StoreDetails only
	Pattern     *string                     `json:"pattern"`
	Fields      *db.JSON[map[string]string] `json:"fields"`
	Line        *crypt.Encrypted[string]    `json:"-" db:"line"` // StoreDetails only
	Ignored     bool                        `json:"ignored"`
	Fingerprint string                      `json:"fingerprint"` // rule + ip_hash + fields
	FirstSeen   bool                        `json:"first_seen"`  // the first time this app got it
	OccurredAt  time.Time                   `json:"occurred_at"`
	CreatedAt   time.Time                   `json:"created_at"`
	UpdatedAt   time.Time                   `json:"updated_at"`
}

func (AgentEvent) TableName() string { return "scanner_guard_agent_events" }

// AgentEventRecorded is dispatched for every stored agent event.
type AgentEventRecorded struct{ Event AgentEvent }

// AgentMetric is one agent rule's matching lines in one hour.
type AgentMetric struct {
	ID      int64     `json:"id"`
	Source  string    `json:"source"`
	Rule    string    `json:"rule"`
	Hour    time.Time `json:"hour"`
	Matches int64     `json:"matches"`
}

func (AgentMetric) TableName() string { return "scanner_guard_agent_metrics" }

// AgentRule overrides the threshold, window and ban steps of every agent rule with its name.
// Durations are written like the agent's: "10m", "1d"; Ban is comma separated, one per offense.
type AgentRule struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Threshold int       `json:"threshold"`
	Window    string    `json:"window"`
	Ban       string    `json:"ban"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (AgentRule) TableName() string { return "scanner_guard_agent_rules" }

// Agent rule limits.
const (
	MaxRuleThreshold = 10000
	MaxRuleWindow    = 30 * 86400
	MaxRuleBan       = 365 * 86400
	MaxRuleSteps     = 10
)

var durationPattern = regexp.MustCompile(`^\s*(\d{1,7})\s*([smhd])\s*$`)

// ParseDuration reads "10m" as seconds; ok false unless a positive number and s, m, h or d.
func ParseDuration(value string) (int, bool) {
	m := durationPattern.FindStringSubmatch(value)
	if m == nil {
		return 0, false
	}
	n, _ := strconv.Atoi(m[1])
	return n * map[string]int{"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]], n > 0
}

// ParseSteps reads "1d, 7d" as seconds per step; ok false unless every step parses within limits.
func ParseSteps(value string) ([]int, bool) {
	var steps []int
	for _, step := range strings.Split(value, ",") {
		seconds, ok := ParseDuration(step)
		if !ok || seconds > MaxRuleBan {
			return nil, false
		}
		steps = append(steps, seconds)
	}
	return steps, len(steps) <= MaxRuleSteps
}

// AgentRulePayload is what the agents receive for a rule, in seconds.
type AgentRulePayload struct {
	Threshold int   `json:"threshold"`
	Window    int   `json:"window"`
	Ban       []int `json:"ban"`
}

// Payload is the rule for the agents; ok false when a value is out of range.
func (r AgentRule) Payload() (AgentRulePayload, bool) {
	window, okWindow := ParseDuration(r.Window)
	ban, okBan := ParseSteps(r.Ban)
	if r.Threshold < 1 || r.Threshold > MaxRuleThreshold || !okWindow || window > MaxRuleWindow || !okBan {
		return AgentRulePayload{}, false
	}
	return AgentRulePayload{Threshold: r.Threshold, Window: window, Ban: ban}, true
}

// NginxRuleNames are the optional nginx rules the agent ships, with what each blocks.
var NginxRuleNames = map[string]string{
	"cms":         "WordPress, Joomla and phpMyAdmin paths (wp-login.php, xmlrpc.php, /administrator/, /phpmyadmin). Only for servers without them.",
	"rfi":         "A full URL in a parameter (remote file inclusion). Also matches redirect and callback URLs.",
	"encoded":     "A percent-encoded letter (%55NION). Browsers don't send these, some API clients do.",
	"empty-agent": "No User-Agent at all. Also blocks some monitors and webhooks.",
}

// AgentNginxRule turns an optional agent nginx rule on for every agent but the Except sources.
type AgentNginxRule struct {
	ID        int64              `json:"id"`
	Name      string             `json:"name"`
	Enabled   bool               `json:"enabled"`
	Except    *db.JSON[[]string] `json:"except"`
	CreatedAt time.Time          `json:"created_at"`
	UpdatedAt time.Time          `json:"updated_at"`
}

func (AgentNginxRule) TableName() string { return "scanner_guard_agent_nginx_rules" }

// AppliesTo reports the rule on for source.
func (r AgentNginxRule) AppliesTo(source string) bool {
	_, known := NginxRuleNames[r.Name]
	return r.Enabled && known && (r.Except == nil || !slices.Contains(r.Except.V, source))
}

// Diagnosis limits: capture seconds, resend and expiry of an unanswered request.
const (
	MaxDiagnosisCapture  = 120
	DiagnosisResendAfter = 10 * time.Minute
	DiagnosisExpireAfter = time.Hour
)

// DiagnosisRequest groups the diagnoses of one IP asked of several servers.
type DiagnosisRequest struct {
	ID          int64                   `json:"id"`
	IP          crypt.Encrypted[string] `json:"-" db:"ip"`
	Capture     int                     `json:"capture"`
	RequestedBy *string                 `json:"requested_by"`
	CreatedAt   time.Time               `json:"created_at"`
	UpdatedAt   time.Time               `json:"updated_at"`
}

func (DiagnosisRequest) TableName() string { return "scanner_guard_diagnosis_requests" }

// AgentDiagnosis is a diagnosis of one IP asked of one agent: it gets it in its next pull, runs
// diagnose and posts the report back.
type AgentDiagnosis struct {
	ID          int64                    `json:"id"`
	RequestID   *int64                   `json:"request_id"`
	Source      string                   `json:"source"`
	IP          crypt.Encrypted[string]  `json:"-" db:"ip"`
	Capture     int                      `json:"capture"` // seconds of tcpdump, 0 = none
	Report      *crypt.Encrypted[string] `json:"-" db:"report"`
	SentAt      *time.Time               `json:"sent_at"`
	CompletedAt *time.Time               `json:"completed_at"`
	CreatedAt   time.Time                `json:"created_at"`
	UpdatedAt   time.Time                `json:"updated_at"`
}

func (AgentDiagnosis) TableName() string { return "scanner_guard_agent_diagnostics" }

// Status is done, expired, running or waiting.
func (d AgentDiagnosis) Status() string {
	switch {
	case d.CompletedAt != nil:
		return "done"
	case !d.CreatedAt.After(time.Now().Add(-DiagnosisExpireAfter)):
		return "expired"
	case d.SentAt != nil:
		return "running"
	}
	return "waiting"
}

// Sign is the HMAC of a request: hex sha256 of timestamp+body with secret.
func Sign(timestamp, body, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + body))
	return hex.EncodeToString(mac.Sum(nil))
}

// SignResponse is the HMAC of a denylist response, bound to the request it answers.
func SignResponse(timestamp, requestSignature, source, body, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strings.Join([]string{"response", timestamp, requestSignature, source, body}, "\n")))
	return hex.EncodeToString(mac.Sum(nil))
}

// SecretFor is source's own secret (Config.Secrets), else the shared Config.Secret.
func (g *ScannerGuard) SecretFor(source string) string {
	if secret, ok := g.config.Secrets[source]; ok {
		return secret
	}
	return g.config.Secret
}

// CanonicalIP compresses an IP ("2001:0db8::0001" → "2001:db8::1"); anything else is unchanged.
func CanonicalIP(ip string) string {
	if addr, err := netip.ParseAddr(strings.TrimSpace(ip)); err == nil {
		return addr.Unmap().String()
	}
	return ip
}

var hostPattern = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,62}\.)*[a-z0-9_-]{1,63}|\[[0-9a-f:.]+\])$`)
var portSuffix = regexp.MustCompile(`:\d+$`)

// CleanHost is a host as stored: lower-cased, no port or trailing dot, a DNS name or IP; "" else.
func CleanHost(host string) string {
	host = strings.TrimRight(portSuffix.ReplaceAllString(strings.ToLower(strings.TrimSpace(host)), ""), ".")
	if host == "_" || len(host) > 255 || !hostPattern.MatchString(host) {
		return ""
	}
	return host
}

var hostField = regexp.MustCompile(`(?:^|\s)host=(\S+)`)

// hostFromEvidence is the most frequent host= of an agent's log lines.
func hostFromEvidence(evidence []string) string {
	counts := map[string]int{}
	for _, line := range evidence {
		if m := hostField.FindStringSubmatch(line); m != nil {
			if host := CleanHost(m[1]); host != "" {
				counts[host]++
			}
		}
	}
	best := ""
	for _, host := range slices.Sorted(maps.Keys(counts)) {
		if counts[host] > counts[best] {
			best = host
		}
	}
	return best
}

func compareVersions(a, b string) int {
	pa, pb := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := range max(len(pa), len(pb)) {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if c := cmp.Compare(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// ForwardedBan is a ban a satellite app or an agent forwarded.
type ForwardedBan struct {
	IP, Reason, MatchedValue string
	HitCount                 int64
	BannedAt, ExpiresAt      time.Time
	Offense                  *int32
	Source, Path, Host       string
	Evidence                 []string
}

// RecordForwardedBan stores a forwarded ban like a local one, with the sender's expiry. nil when
// the IP is ignored or the same source forwarded it moments ago.
func (g *ScannerGuard) RecordForwardedBan(ctx context.Context, f ForwardedBan) (*Ban, error) {
	addr, err := netip.ParseAddr(f.IP)
	if err != nil {
		return nil, fmt.Errorf("invalid IP: %s", f.IP)
	}
	addr = addr.Unmap()
	if ignored, err := g.IsIPIgnored(ctx, addr); err != nil || ignored {
		return nil, err
	}
	ip := addr.String()
	hash := g.HashIP(ctx, ip)
	claim := min(time.Minute, max(time.Until(f.ExpiresAt), time.Second))
	if claimed, err := g.Cache(ctx).Add(ctx, prefix+":banning:"+hash+":"+f.Source, true, claim); err != nil || !claimed {
		return nil, err
	}
	ban, err := g.store(ctx, banRow{ip: ip, hash: hash, reason: f.Reason, matched: f.MatchedValue, hits: f.HitCount,
		bannedAt: f.BannedAt, expiresAt: f.ExpiresAt, offense: f.Offense, source: f.Source, path: f.Path,
		host: f.Host, evidence: f.Evidence})
	if err != nil {
		_ = g.Cache(ctx).Forget(ctx, prefix+":banning:"+hash+":"+f.Source)
	}
	return ban, err
}

// RecordFleetHits adds what one agent matched per rule and IP to the fleet's count, and bans an
// IP once the servers together reach a Config.FleetRules threshold within its window (source
// "fleet"). It returns the bans made.
func (g *ScannerGuard) RecordFleetHits(ctx context.Context, source string, hits map[string]map[string]int64) (int, error) {
	bans := 0
	c := g.Cache(ctx)
	for _, rule := range slices.Sorted(maps.Keys(hits)) {
		cfg, ok := g.config.FleetRules[rule]
		if !ok {
			continue
		}
		threshold, window := max(cfg.Threshold, 1), max(cfg.Window, time.Minute)
		for _, raw := range slices.Sorted(maps.Keys(hits[rule])) {
			lines := hits[rule][raw]
			addr, err := netip.ParseAddr(raw)
			if err != nil || lines < 1 {
				continue
			}
			addr = addr.Unmap()
			ip := addr.String()
			hash := g.HashIP(ctx, ip)
			if ignored, err := g.IsIPIgnored(ctx, addr); err != nil || ignored {
				if err != nil {
					return bans, err
				}
				continue
			}
			if banned, err := g.IsBanned(ctx, hash); err != nil || banned {
				if err != nil {
					return bans, err
				}
				continue
			}
			// ponytail: a fixed window from the first line seen, not a sliding one.
			key := prefix + ":fleet:" + rule + ":" + hash
			total, err := c.IncrementOrAdd(ctx, key, lines, window)
			if err != nil {
				return bans, err
			}
			servers, _, err := c.Get[map[string]int64](ctx, key+":servers")
			if err != nil {
				return bans, err
			}
			if servers == nil {
				servers = map[string]int64{}
			}
			servers[source] += lines
			if total < threshold {
				if err := c.Put(ctx, key+":servers", servers, window); err != nil {
					return bans, err
				}
				continue
			}
			_ = c.Forget(ctx, key)
			_ = c.Forget(ctx, key+":servers")
			names := slices.SortedFunc(maps.Keys(servers), func(a, b string) int {
				return cmp.Or(cmp.Compare(servers[b], servers[a]), cmp.Compare(a, b))
			})
			parts := make([]string, len(names))
			for i, name := range names {
				parts[i] = fmt.Sprintf("%s %d", name, servers[name])
			}
			evidence := clip(fmt.Sprintf("%d lines across %d servers within %s: %s", total, len(servers), window, strings.Join(parts, ", ")), 1000)
			ban, err := g.BanFleet(ctx, ip, rule, total, []string{evidence})
			if err != nil {
				return bans, err
			}
			if ban != nil {
				bans++
			}
		}
	}
	return bans, nil
}

// BanFleet bans ip for rule with source "fleet", lasting Config.FleetBan by offense.
func (g *ScannerGuard) BanFleet(ctx context.Context, ip, rule string, hits int64, evidence []string) (*Ban, error) {
	hash := g.HashIP(ctx, CanonicalIP(ip))
	since := time.Now().UTC().Add(-days(g.config.EscalationLookbackDays))
	previous, err := model.Query[Ban]().WhereEq("ip_hash", hash).WhereEq("reason", rule).WhereGe("banned_at", since).
		OrderByDesc("offense").First(ctx)
	offense := int32(1)
	if err == nil && previous.Offense != nil {
		offense = *previous.Offense + 1
	} else if err != nil && !db.IsNotFound(err) {
		return nil, err
	}
	steps := g.config.FleetBan
	if len(steps) == 0 {
		steps = []time.Duration{24 * time.Hour}
	}
	now := time.Now().UTC()
	return g.RecordForwardedBan(ctx, ForwardedBan{IP: ip, Reason: rule, MatchedValue: "fleet", HitCount: max(hits, 1),
		BannedAt: now, ExpiresAt: now.Add(steps[min(int(offense), len(steps))-1]), Offense: &offense,
		Source: "fleet", Evidence: evidence})
}

// FleetOffense is an IP's highest offense for a reason within the escalation lookback.
type FleetOffense struct {
	IP       string `json:"ip"`
	Reason   string `json:"reason"`
	Offense  int32  `json:"offense"`
	BannedAt string `json:"banned_at"`
}

// FleetOffenses lets every agent escalate an IP another server already banned. IPs whose raw IP
// is gone, or ignored, are left out.
func (g *ScannerGuard) FleetOffenses(ctx context.Context) ([]FleetOffense, error) {
	since := time.Now().UTC().Add(-days(g.config.EscalationLookbackDays))
	rows, err := model.Query[Ban]().WhereNotNull("offense").WhereGe("banned_at", since).OrderByDesc("banned_at").Get(ctx)
	if err != nil {
		return nil, err
	}
	ignoreList, err := g.list(ctx, g.config.IPIgnore, KindIgnore)
	if err != nil {
		return nil, err
	}
	ignore := narrow(ignoreList)
	type key struct{ hash, reason string }
	order := []key{}
	best := map[key]FleetOffense{}
	ips := map[string]string{}
	for _, ban := range rows {
		if _, ok := ips[ban.IPHash]; !ok {
			if raw, err := g.rawIP(ctx, ban); err == nil && raw != "" {
				ips[ban.IPHash] = raw
			}
		}
		k := key{ban.IPHash, ban.Reason}
		if o, ok := best[k]; !ok {
			order = append(order, k)
			best[k] = FleetOffense{Reason: ban.Reason, Offense: *ban.Offense, BannedAt: ban.BannedAt.UTC().Format(time.RFC3339)}
		} else if *ban.Offense > o.Offense {
			o.Offense = *ban.Offense
			best[k] = o
		}
	}
	out := []FleetOffense{}
	for _, k := range order {
		ip := ips[k.hash]
		addr, err := netip.ParseAddr(ip)
		if err != nil || IPInList(addr, ignore) {
			continue
		}
		o := best[k]
		o.IP = ip
		out = append(out, o)
	}
	return out, nil
}

// rawIP is a ban's IP: the cached raw IP, else the stored one (StoreDetails); "" when gone.
func (g *ScannerGuard) rawIP(ctx context.Context, ban Ban) (string, error) {
	raw, ok, err := g.Cache(ctx).Get[string](ctx, prefix+":raw-ip:"+ban.IPHash)
	if err != nil {
		return "", err
	}
	if !ok && ban.IP != nil {
		raw = ban.IP.Value
	}
	if addr, err := netip.ParseAddr(raw); err == nil && g.HashIP(ctx, addr.String()) == ban.IPHash {
		return addr.String(), nil
	}
	return "", nil
}

// BansByHost counts bans per attacked site over the last days, most first, at most limit.
func (g *ScannerGuard) BansByHost(ctx context.Context, days, limit int) (map[string]int64, error) {
	type row struct {
		Host string
		Bans int64
	}
	rows, err := db.Table("scanner_guard_bans").WhereNotNull("host").Where("banned_at", ">=", time.Now().UTC().AddDate(0, 0, -days)).
		SelectRaw("host, count(*) as bans").GroupBy("host").OrderByDesc("bans").OrderBy("host").Limit(limit).Get[row](ctx)
	out := map[string]int64{}
	for _, r := range rows {
		out[r.Host] = r.Bans
	}
	return out, err
}

// DenylistBan is one ban of the pulled denylist.
type DenylistBan struct {
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
	ExpiresAt string `json:"expires_at"`
}

// DueDiagnosis is a diagnosis an agent gets in its pull.
type DueDiagnosis struct {
	ID      int64  `json:"id"`
	IP      string `json:"ip"`
	Capture int    `json:"capture"`
}

// Denylist is what an agent (or a satellite app) pulls: active bans whose raw IP is known (one
// per IP, latest expiry), the static lists and the agent rules; with a source also its nginx
// rules, its due diagnoses (marked sent), the fleet offenses and an update it is asked to run.
func (g *ScannerGuard) Denylist(ctx context.Context, source string) (map[string]any, error) {
	ignoreList, err := g.list(ctx, g.config.IPIgnore, KindIgnore)
	if err != nil {
		return nil, err
	}
	ignore := narrow(ignoreList)
	active, err := model.Query[Ban]().WhereGt("expires_at", time.Now().UTC()).OrderByDesc("expires_at").OrderBy("id").Get(ctx)
	if err != nil {
		return nil, err
	}
	bans, seen := []DenylistBan{}, map[string]bool{}
	for _, ban := range active {
		ip, err := g.rawIP(ctx, ban)
		if err != nil {
			return nil, err
		}
		addr, perr := netip.ParseAddr(ip)
		if perr != nil || seen[ip] || IPInList(addr, ignore) {
			continue
		}
		seen[ip] = true
		bans = append(bans, DenylistBan{IP: ip, Reason: ban.Reason, ExpiresAt: ban.ExpiresAt.UTC().Format(time.RFC3339)})
	}
	blocklist, err := g.list(ctx, g.config.IPBlocklist, KindIP)
	if err != nil {
		return nil, err
	}
	patterns, err := g.list(ctx, g.config.UserAgentBlocklist.Patterns, KindUserAgent)
	if err != nil {
		return nil, err
	}
	rules, err := g.AgentRules(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"bans": bans, "ip_blocklist": nonNil(blocklist), "user_agent_patterns": nonNil(patterns),
		"ignore": nonNil(ignoreList), "agent_rules": rules}
	if source == "" {
		return out, nil
	}
	nginx, err := model.Query[AgentNginxRule]().OrderBy("name").Get(ctx)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, r := range nginx {
		if r.AppliesTo(source) {
			names = append(names, r.Name)
		}
	}
	out["nginx_rules"] = names
	if out["diagnostics"], err = g.dueDiagnoses(ctx, source); err != nil {
		return nil, err
	}
	if out["offenses"], err = g.FleetOffenses(ctx); err != nil {
		return nil, err
	}
	agent, err := model.Query[Agent]().WhereEq("source", source).First(ctx)
	if err == nil && agent.IsUpdatePending() {
		out["update"] = map[string]string{"version": *agent.UpdateTo}
	} else if err != nil && !db.IsNotFound(err) {
		return nil, err
	}
	return out, nil
}

func nonNil(list []string) []string {
	if list == nil {
		return []string{}
	}
	return list
}

func (g *ScannerGuard) dueDiagnoses(ctx context.Context, source string) ([]DueDiagnosis, error) {
	now := time.Now().UTC()
	due, err := model.Query[AgentDiagnosis]().WhereEq("source", source).WhereNull("completed_at").
		WhereGt("created_at", now.Add(-DiagnosisExpireAfter)).
		WhereGroup(func(q *model.Builder[AgentDiagnosis]) *model.Builder[AgentDiagnosis] {
			return q.WhereNull("sent_at").OrWhereLe("sent_at", now.Add(-DiagnosisResendAfter))
		}).OrderBy("id").Get(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]DueDiagnosis, len(due))
	ids := make([]int64, len(due))
	for i, d := range due {
		out[i] = DueDiagnosis{ID: d.ID, IP: d.IP.Value, Capture: d.Capture}
		ids[i] = d.ID
	}
	if len(ids) > 0 {
		if _, err := model.Query[AgentDiagnosis]().WhereIn("id", ids).Update(ctx, db.Values{"sent_at": now}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// AgentRules are the rule overrides for the agents by name; invalid rows are left out.
func (g *ScannerGuard) AgentRules(ctx context.Context) (map[string]AgentRulePayload, error) {
	rows, err := model.Query[AgentRule]().OrderBy("name").Get(ctx)
	out := map[string]AgentRulePayload{}
	for _, r := range rows {
		if p, ok := r.Payload(); ok {
			out[r.Name] = p
		}
	}
	return out, err
}

var releaseVersion = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

// RequestAgentUpdate asks these agents to update to version in their next pull and clears their
// last update error. It returns how many were asked.
func (g *ScannerGuard) RequestAgentUpdate(ctx context.Context, sources []string, version string) (int64, error) {
	if !releaseVersion.MatchString(version) {
		return 0, fmt.Errorf("%q is not a scanner-guard-agent release version (like 2.14.0)", version)
	}
	if len(sources) == 0 {
		return 0, nil
	}
	return model.Query[Agent]().WhereIn("source", sources).Update(ctx, db.Values{"update_to": version, "update_error": nil})
}

// RequestDiagnosis asks each source's agent for a diagnosis of ip with a capture of capture
// seconds (0 to MaxDiagnosisCapture), under one request recording requestedBy.
func (g *ScannerGuard) RequestDiagnosis(ctx context.Context, ip string, sources []string, capture int, requestedBy string) ([]AgentDiagnosis, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return nil, fmt.Errorf("not an IP address: %s", ip)
	}
	if capture < 0 || capture > MaxDiagnosisCapture {
		return nil, fmt.Errorf("the capture must be 0 to %d seconds", MaxDiagnosisCapture)
	}
	ip = addr.Unmap().String()
	request := DiagnosisRequest{IP: crypt.NewEncrypted(ip), Capture: capture}
	if requestedBy != "" {
		request.RequestedBy = &requestedBy
	}
	if err := model.Create(ctx, &request); err != nil {
		return nil, err
	}
	var out []AgentDiagnosis
	for _, source := range slices.Compact(slices.Sorted(slices.Values(sources))) {
		d := AgentDiagnosis{RequestID: &request.ID, Source: source, IP: crypt.NewEncrypted(ip), Capture: capture}
		if err := model.Create(ctx, &d); err != nil {
			return out, err
		}
		out = append(out, d)
	}
	return out, nil
}

// RecordDiagnosis stores the report of an open diagnosis of source; false when there is none.
func (g *ScannerGuard) RecordDiagnosis(ctx context.Context, source string, id int64, report string) (bool, error) {
	d, err := model.Query[AgentDiagnosis]().WhereEq("id", id).WhereEq("source", source).WhereNull("completed_at").First(ctx)
	if db.IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	encrypted := crypt.NewEncrypted(report)
	return true, model.Update(ctx, &d, db.Values{"report": &encrypted, "completed_at": time.Now().UTC()})
}

// EventFingerprint identifies the same event sent again: rule, IP hash and sorted fields.
func EventFingerprint(rule, ipHash string, fields map[string]string) string {
	encoded, _ := json.Marshal(fields) // map keys marshal sorted
	if len(fields) == 0 {
		encoded = []byte("[]")
	}
	sum := sha256.Sum256([]byte(rule + "\x00" + ipHash + "\x00" + string(encoded)))
	return hex.EncodeToString(sum[:])
}

// RecordAgentEvent stores an agent report rule's event and dispatches AgentEventRecorded.
func (g *ScannerGuard) RecordAgentEvent(ctx context.Context, source, rule, ip, pattern string, fields map[string]string, line string, ignored bool, at time.Time) (AgentEvent, error) {
	ip = CanonicalIP(ip)
	hash := g.HashIP(ctx, ip)
	fingerprint := EventFingerprint(rule, hash, fields)
	seen, err := model.Query[AgentEvent]().WhereEq("fingerprint", fingerprint).Exists(ctx)
	if err != nil {
		return AgentEvent{}, err
	}
	e := AgentEvent{Source: source, Rule: rule, IPHash: hash, Ignored: ignored, Fingerprint: fingerprint,
		FirstSeen: !seen, OccurredAt: at.UTC(), Fields: &db.JSON[map[string]string]{V: fields}}
	if pattern != "" {
		e.Pattern = &pattern
	}
	if g.config.StoreDetails {
		encIP := crypt.NewEncrypted(ip)
		e.IP = &encIP
		if line != "" {
			encLine := crypt.NewEncrypted(line)
			e.Line = &encLine
		}
	}
	if err := model.Create(ctx, &e); err != nil {
		return e, err
	}
	return e, event.Dispatch(ctx, AgentEventRecorded{Event: e})
}

// RecordAgentMatches adds a heartbeat's matching lines per rule to the current hour of source.
func (g *ScannerGuard) RecordAgentMatches(ctx context.Context, source string, matches map[string]int64) error {
	hour := time.Now().UTC().Truncate(time.Hour)
	for _, rule := range slices.Sorted(maps.Keys(matches)) {
		n := matches[rule]
		if n <= 0 {
			continue
		}
		q := db.Table("scanner_guard_agent_metrics").WhereEq("source", source).WhereEq("rule", rule).WhereEq("hour", hour)
		// ponytail: update-then-insert; one heartbeat a minute per source never races itself.
		updated, err := q.Increment(ctx, "matches", n)
		if err != nil {
			return err
		}
		if updated == 0 {
			if err := db.Table("scanner_guard_agent_metrics").Insert(ctx, db.Values{"source": source, "rule": rule, "hour": hour, "matches": n}); err != nil {
				return err
			}
		}
	}
	return nil
}

// RecordAgentPublicIP stores where an agent's request came from as its egress IP, and as its
// public IP unless Config.PublicIPs names one for the source.
func (g *ScannerGuard) RecordAgentPublicIP(ctx context.Context, agent *Agent, ip string) error {
	values := db.Values{}
	if addr, err := netip.ParseAddr(ip); err == nil {
		values["egress_ip"] = addr.Unmap().String()
		values["public_ip"] = addr.Unmap().String()
	}
	if configured, ok := g.config.PublicIPs[agent.Source]; ok {
		values["public_ip"] = nil
		if addr, err := netip.ParseAddr(configured); err == nil {
			values["public_ip"] = addr.Unmap().String()
		}
	}
	if len(values) == 0 {
		return nil
	}
	return model.Update(ctx, agent, values)
}
