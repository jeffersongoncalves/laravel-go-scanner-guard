// Package scannerguard is scanner and bot protection for Laravel for Go.
//
// [BlockScannerRequests] (appended to the global middleware by Register) rejects blocked and
// banned IPs, and bans an IP that probes scanner paths, sends a blocked user agent, comes from a
// blocked ASN or floods the app with 404s. Bans are rows in scanner_guard_bans, cached for the
// fast path. [DenylistSink]s (separate modules: nginx, apache, caddy...) get the full denylist from
// scanner-guard:sync-denylist, so banned IPs stop before the app. scanner-guard:aggregate-and-prune
// folds bans into daily stats and prunes old rows. With Config.Server it is also the central app of
// a fleet of scanner-guard-agents and satellite apps (see fleet.go).
package scannerguard

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/schedule"

	ipr "github.com/jeffersongoncalves/laravel-go-ip-reputation"
	vf "github.com/jeffersongoncalves/laravel-go-visitor-fingerprint"
)

const prefix = "scanner-guard"

func days(n int) time.Duration { return time.Duration(n) * 24 * time.Hour }

// DenylistEntry is one line of the denylist: an IP or CIDR, why, and until when (nil = static).
type DenylistEntry struct {
	IP        string
	Reason    string // "static" or a ban reason, limited to [A-Za-z0-9_.-]
	ExpiresAt *time.Time
}

// DenylistSink pushes the denylist to something that blocks before the app (web server, CDN,
// WAF). It gets the full list every time: replace the previous state, never diff.
type DenylistSink interface {
	Name() string
	// Sync replaces the blocked set with entries (static entries first). An error marks this
	// sink failed for the run; the others still run.
	Sync(ctx context.Context, entries []DenylistEntry) error
}

// BanRequest is what [ScannerGuard.Ban] records.
type BanRequest struct {
	IP, Reason, MatchedValue string
	HitCount                 int64 // at least 1
	Path, Host               string
	Duration                 time.Duration // instead of BanDuration/escalation when > 0
}

// ScannerGuard is the package and the service.
type ScannerGuard struct {
	configure []func(cfg *Config)
	config    Config
	mu        sync.RWMutex
	sinks     []DenylistSink
}

// New returns the package. Configure functions run after the env is read.
func New(configure ...func(cfg *Config)) *ScannerGuard {
	return &ScannerGuard{configure: configure}
}

// Register reads SCANNER_GUARD_*, installs the service, the migration, the global middleware, the
// commands, the per-minute denylist sync and the daily aggregate-and-prune.
func (g *ScannerGuard) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	seconds := func(name string, fallback time.Duration) time.Duration {
		return time.Duration(env.Int(name, int(fallback/time.Second))) * time.Second
	}
	cfg.Enabled = env.Bool("SCANNER_GUARD_ENABLED", cfg.Enabled)
	cfg.StoreDetails = env.Bool("SCANNER_GUARD_STORE_DETAILS", false)
	cfg.BanThreshold = int64(env.Int("SCANNER_GUARD_BAN_THRESHOLD", int(cfg.BanThreshold)))
	cfg.BanWindow = seconds("SCANNER_GUARD_BAN_WINDOW", cfg.BanWindow)
	cfg.BanDuration = seconds("SCANNER_GUARD_BAN_DURATION", cfg.BanDuration)
	cfg.EscalationLookbackDays = env.Int("SCANNER_GUARD_ESCALATION_LOOKBACK_DAYS", cfg.EscalationLookbackDays)
	cfg.NotFoundThreshold = int64(max(env.Int("SCANNER_GUARD_NOT_FOUND_THRESHOLD", 0), 0))
	cfg.NotFoundWindow = seconds("SCANNER_GUARD_NOT_FOUND_WINDOW", cfg.NotFoundWindow)
	cfg.UserAgentBlocklist.BlockEmpty = env.Bool("SCANNER_GUARD_BLOCK_EMPTY_USER_AGENT", false)
	cfg.UserAgentBlocklist.Ban = env.String("SCANNER_GUARD_USER_AGENT_ACTION", "ban") != "reject"
	if driver := env.String("SCANNER_GUARD_REPUTATION_DRIVER", ""); driver != "" {
		p, err := ipr.ParseProvider(driver)
		if err != nil {
			return err
		}
		cfg.Reputation.Provider = p
	}
	cfg.Reputation.Check = env.Bool("SCANNER_GUARD_REPUTATION_CHECK", false)
	cfg.Reputation.Report = env.Bool("SCANNER_GUARD_REPUTATION_REPORT", false)
	cfg.Store = env.String("SCANNER_GUARD_STORE", "")
	cfg.NegativeCacheTTL = seconds("SCANNER_GUARD_NEGATIVE_CACHE_TTL", cfg.NegativeCacheTTL)
	cfg.ResponseStatus = env.Int("SCANNER_GUARD_RESPONSE_STATUS", cfg.ResponseStatus)
	cfg.SyncOnBan = env.Bool("SCANNER_GUARD_SYNC_ON_BAN", cfg.SyncOnBan)
	cfg.RetentionDays = env.Int("SCANNER_GUARD_RETENTION_DAYS", cfg.RetentionDays)
	purge := 0
	if cfg.StoreDetails {
		purge = -1
	}
	cfg.PurgeExpiredAfterDays = env.Int("SCANNER_GUARD_PURGE_EXPIRED_AFTER_DAYS", purge)
	cfg.AutoPrune = env.Bool("SCANNER_GUARD_AUTO_PRUNE", cfg.AutoPrune)
	cfg.Server = env.Bool("SCANNER_GUARD_HTTP_SERVER_ENABLED", false)
	cfg.ServerPath = env.String("SCANNER_GUARD_HTTP_SERVER_PATH", cfg.ServerPath)
	cfg.Secret = env.String("SCANNER_GUARD_HTTP_SECRET", "")
	cfg.Tolerance = seconds("SCANNER_GUARD_HTTP_TOLERANCE", cfg.Tolerance)
	cfg.SnapshotRetentionDays = env.Int("SCANNER_GUARD_SNAPSHOT_RETENTION_DAYS", cfg.SnapshotRetentionDays)
	cfg.FindingsWebhook = env.String("SCANNER_GUARD_FINDINGS_WEBHOOK", "")
	for _, configure := range g.configure {
		configure(&cfg)
	}
	g.config = cfg
	g.mu.Lock()
	g.sinks = slices.Clone(cfg.Sinks)
	g.mu.Unlock()

	app.Services(g)
	app.Migrations(Migrations...)
	app.Jobs(NormalizeSnapshot{})
	app.Commands(&AggregateAndPruneCommand{}, &SyncDenylistCommand{}, &BanCommand{}, &UnbanCommand{})
	app.Schedule(func(_ context.Context, s *schedule.Schedule) {
		s.Call("scanner-guard:sync-denylist", func(ctx context.Context) error {
			_, err := From(ctx).SyncDenylist(ctx)
			return err
		}).EveryMinute()
		if cfg.AutoPrune {
			s.Call("scanner-guard:aggregate-and-prune", func(ctx context.Context) error {
				_, err := From(ctx).AggregateAndPrune(ctx, false)
				return err
			}).Daily()
		}
	})
	if cfg.Server {
		app.Bare(func(route *routing.Router, _ *config.Config) { g.serverRoutes(route) })
	}
	if cfg.Middleware {
		// Global, not Web: probes and 404s hit no route, and the web group only runs on routes.
		app.Middleware(func(m *laravel.Middleware) { m.Global.Append(BlockScannerRequests{}) })
	}
	return nil
}

// From returns the service installed on ctx's application.
func From(ctx context.Context) *ScannerGuard {
	return laravel.ServicesOf[*ScannerGuard](ctx)
}

// Config returns the settings in use.
func (g *ScannerGuard) Config() Config { return g.config }

// AddSink adds a denylist sink at runtime (Config.Sinks is the usual place).
func (g *ScannerGuard) AddSink(sink DenylistSink) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sinks = append(g.sinks, sink)
}

// Sinks returns the denylist sinks.
func (g *ScannerGuard) Sinks() []DenylistSink {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return slices.Clone(g.sinks)
}

// Cache is the cache store scanner-guard uses (SCANNER_GUARD_STORE), for sinks that keep state.
func (g *ScannerGuard) Cache(ctx context.Context) *cache.Cache {
	if g.config.Store != "" {
		return cache.Use(g.config.Store)
	}
	return cache.From(ctx)
}

// HashIP is the salted hash stored in ip_hash (needs the visitor-fingerprint package).
func (g *ScannerGuard) HashIP(ctx context.Context, ip string) string {
	return vf.From(ctx).HashIP(ip)
}

type kindValue struct{ Kind, Value string }

// list is the config list plus the runtime entries of kind (cached for a minute).
func (g *ScannerGuard) list(ctx context.Context, config []string, kind string) ([]string, error) {
	key := prefix + ":blocklist"
	c := g.Cache(ctx)
	all, ok, err := c.Get[[]kindValue](ctx, key)
	if err != nil {
		return nil, err
	}
	if !ok {
		rows, err := model.Query[BlocklistEntry]().Get(ctx)
		if err != nil {
			return nil, err
		}
		all = make([]kindValue, len(rows))
		for i, row := range rows {
			all[i] = kindValue{row.Kind, row.Value}
		}
		if err := c.Put(ctx, key, all, time.Minute); err != nil {
			return nil, err
		}
	}
	out := slices.Clone(config)
	for _, entry := range all {
		if entry.Kind == kind {
			out = append(out, entry.Value)
		}
	}
	return out, nil
}

// Block adds a runtime entry (KindIP, KindUserAgent or KindIgnore) and syncs the sinks. A
// duplicate is a no-op.
func (g *ScannerGuard) Block(ctx context.Context, kind, value, note string) error {
	exists, err := model.Query[BlocklistEntry]().WhereEq("kind", kind).WhereEq("value", value).Exists(ctx)
	if err != nil {
		return err
	}
	if !exists {
		entry := BlocklistEntry{Kind: kind, Value: value}
		if note != "" {
			entry.Note = &note
		}
		if err := model.Create(ctx, &entry); err != nil {
			return err
		}
	}
	return g.blocklistChanged(ctx)
}

// Unblock removes a runtime entry and syncs the sinks.
func (g *ScannerGuard) Unblock(ctx context.Context, kind, value string) error {
	if _, err := model.Query[BlocklistEntry]().WhereEq("kind", kind).WhereEq("value", value).Delete(ctx); err != nil {
		return err
	}
	return g.blocklistChanged(ctx)
}

func (g *ScannerGuard) blocklistChanged(ctx context.Context) error {
	if err := g.Cache(ctx).Forget(ctx, prefix+":blocklist"); err != nil {
		return err
	}
	g.queueSync(ctx)
	return nil
}

// IsIPIgnored reports an IP in IPIgnore or a runtime ignore entry.
func (g *ScannerGuard) IsIPIgnored(ctx context.Context, ip netip.Addr) (bool, error) {
	list, err := g.list(ctx, g.config.IPIgnore, KindIgnore)
	return err == nil && IPInList(ip, narrow(list)), err
}

// IsIPBlocked reports an IP in IPBlocklist or a runtime IP entry.
func (g *ScannerGuard) IsIPBlocked(ctx context.Context, ip netip.Addr) (bool, error) {
	list, err := g.list(ctx, g.config.IPBlocklist, KindIP)
	return err == nil && IPInList(ip, list), err
}

// MatchUserAgent returns "empty" for a blank user agent with BlockEmpty, or the matched pattern,
// or "".
func (g *ScannerGuard) MatchUserAgent(ctx context.Context, userAgent string) (string, error) {
	rules := g.config.UserAgentBlocklist
	if strings.TrimSpace(userAgent) == "" {
		if rules.BlockEmpty {
			return "empty", nil
		}
		return "", nil
	}
	patterns, err := g.list(ctx, rules.Patterns, KindUserAgent)
	if err != nil {
		return "", err
	}
	for _, p := range patterns {
		if fnmatch(p, userAgent) {
			return p, nil
		}
	}
	return "", nil
}

// MatchScannerPath returns the scanner path pattern path matches (leading slash ignored), or "".
func (g *ScannerGuard) MatchScannerPath(path string) string {
	path = strings.TrimLeft(path, "/")
	for _, p := range g.config.ScannerPaths {
		if fnmatch(p, path) {
			return p
		}
	}
	return ""
}

// IsASNBlocked reports whether asn ("AS16276 OVH SAS" or "16276") is in ASNBlocklist.
func (g *ScannerGuard) IsASNBlocked(asn string) bool {
	number := asnNumber(asn)
	return number != "" && slices.ContainsFunc(g.config.ASNBlocklist, func(entry string) bool {
		return asnNumber(entry) == number
	})
}

// IsBanned reports an active ban of the IP with hash (cache first, then the database).
func (g *ScannerGuard) IsBanned(ctx context.Context, hash string) (bool, error) {
	c := g.Cache(ctx)
	banKey, freeKey := prefix+":ban:"+hash, prefix+":not-banned:"+hash
	if ok, err := c.Has(ctx, banKey); err != nil || ok {
		return ok, err
	}
	if ok, err := c.Has(ctx, freeKey); err != nil || ok {
		return false, err
	}
	now := time.Now().UTC()
	ban, err := model.Query[Ban]().WhereEq("ip_hash", hash).WhereGt("expires_at", now).OrderByDesc("expires_at").First(ctx)
	if db.IsNotFound(err) {
		if g.config.NegativeCacheTTL > 0 {
			return false, c.Put(ctx, freeKey, true, g.config.NegativeCacheTTL)
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, c.Put(ctx, banKey, true, max(ban.ExpiresAt.Sub(now), time.Second))
}

// hit counts a hit on counter ("hits", "not-found") of hash; returns the count within window.
func (g *ScannerGuard) hit(ctx context.Context, counter, hash string, window time.Duration) (int64, error) {
	return g.Cache(ctx).IncrementOrAdd(ctx, prefix+":"+counter+":"+hash, 1, max(window, time.Second))
}

// nextOffense is the offense this ban would be (nil with escalation off).
func (g *ScannerGuard) nextOffense(ctx context.Context, hash string) (*int32, error) {
	if len(g.config.Escalation) == 0 {
		return nil, nil
	}
	since := time.Now().UTC().Add(-days(g.config.EscalationLookbackDays))
	previous, err := model.Query[Ban]().WhereEq("ip_hash", hash).WhereGe("banned_at", since).
		WhereIn("reason", g.config.EscalationReasons).OrderByDesc("offense").First(ctx)
	offense := int32(1)
	if err == nil && previous.Offense != nil {
		offense = *previous.Offense + 1
	} else if err != nil && !db.IsNotFound(err) {
		return nil, err
	}
	return &offense, nil
}

func (g *ScannerGuard) durationFor(offense *int32) time.Duration {
	steps := g.config.Escalation
	if offense == nil || len(steps) == 0 {
		return g.config.BanDuration
	}
	return steps[min(max(int(*offense)-1, 0), len(steps)-1)]
}

// Ban bans an IP. It returns nil when the IP is ignored or another request is already banning it.
func (g *ScannerGuard) Ban(ctx context.Context, request BanRequest) (*Ban, error) {
	addr, err := netip.ParseAddr(request.IP)
	if err != nil {
		return nil, fmt.Errorf("invalid IP: %s", request.IP)
	}
	addr = addr.Unmap()
	if ignored, err := g.IsIPIgnored(ctx, addr); err != nil || ignored {
		return nil, err
	}
	ip := addr.String()
	hash := g.HashIP(ctx, ip)
	c := g.Cache(ctx)
	claim := min(max(g.config.BanDuration, time.Second), time.Minute)
	if claimed, err := c.Add(ctx, prefix+":banning:"+hash, true, claim); err != nil || !claimed {
		return nil, err
	}

	var offense *int32
	length := request.Duration
	if length <= 0 {
		if offense, err = g.nextOffense(ctx, hash); err != nil {
			return nil, err
		}
		length = g.durationFor(offense)
	}
	now := time.Now().UTC()
	return g.store(ctx, banRow{ip: ip, hash: hash, reason: request.Reason, matched: request.MatchedValue,
		hits: request.HitCount, bannedAt: now, expiresAt: now.Add(length), offense: offense,
		path: request.Path, host: request.Host})
}

// banRow is what store writes.
type banRow struct {
	ip, hash, reason, matched string
	hits                      int64
	bannedAt, expiresAt       time.Time
	offense                   *int32
	source, path, host        string
	evidence                  []string
}

// store writes a ban row, caches it, then checks its reputation and syncs the sinks.
func (g *ScannerGuard) store(ctx context.Context, row banRow) (*Ban, error) {
	ban := Ban{
		IPHash:       row.hash,
		Reason:       clip(row.reason, 30),
		MatchedValue: clip(row.matched, 255),
		HitCount:     max(row.hits, 1),
		BannedAt:     row.bannedAt.UTC(),
		ExpiresAt:    row.expiresAt.UTC(),
		Offense:      row.offense,
	}
	if row.source != "" {
		source := clip(row.source, 100)
		ban.Source = &source
	}
	if g.config.StoreDetails {
		ipValue := crypt.NewEncrypted(row.ip)
		ban.IP = &ipValue
		if row.path != "" {
			path := crypt.NewEncrypted(cleanPath(row.path))
			ban.Path = &path
		}
		if len(row.evidence) > 0 {
			evidence := crypt.NewEncrypted(row.evidence)
			ban.Evidence = &evidence
		}
	}
	if host := cmp.Or(CleanHost(row.host), hostFromEvidence(row.evidence)); host != "" {
		ban.Host = &host
	}
	if err := model.Create(ctx, &ban); err != nil {
		return nil, err
	}

	c := g.Cache(ctx)
	ttl := max(time.Until(ban.ExpiresAt), time.Second)
	if err := c.Put(ctx, prefix+":ban:"+row.hash, true, ttl); err != nil {
		return nil, err
	}
	if err := c.Put(ctx, prefix+":raw-ip:"+row.hash, row.ip, ttl); err != nil {
		return nil, err
	}
	for _, key := range []string{"not-banned", "hits", "not-found"} {
		if err := c.Forget(ctx, prefix+":"+key+":"+row.hash); err != nil {
			return nil, err
		}
	}
	slog.WarnContext(ctx, "scanner-guard: banned an IP", "reason", ban.Reason, "matched", ban.MatchedValue, "hits", ban.HitCount)

	if r := g.config.Reputation; r.Check || r.Report {
		id, ip, path := ban.ID, row.ip, row.path
		laravel.Background(ctx, func(ctx context.Context) error {
			g.reputation(ctx, id, ip, path)
			return nil
		})
	}
	if g.config.SyncOnBan {
		g.queueSync(ctx)
	}
	return &ban, nil
}

// reputation checks (and reports) the reputation of a new ban. Failures are logged, never raised.
func (g *ScannerGuard) reputation(ctx context.Context, banID int64, ip, path string) {
	defer func() {
		if recover() != nil {
			slog.WarnContext(ctx, "scanner-guard: reputation is on but the ip-reputation package isn't installed")
		}
	}()
	service := ipr.From(ctx)
	cfg := g.config.Reputation
	ban, err := model.Find[Ban](ctx, banID)
	if err != nil {
		return
	}
	if cfg.Check {
		// ponytail: a full quota skips the check; PHP retries the job later.
		result, err := service.Check(ctx, ip, false, cfg.Provider)
		if err != nil {
			slog.WarnContext(ctx, "scanner-guard: reputation check failed", "error", err)
		} else {
			var details map[string]any
			raw, _ := json.Marshal(result)
			_ = json.Unmarshal(raw, &details)
			if err := model.Update(ctx, &ban, db.Values{"reputation": result.Verdict(), "reputation_details": db.NewJSON(details)}); err != nil {
				slog.WarnContext(ctx, "scanner-guard: storing the reputation failed", "error", err)
			}
		}
	}
	if categories := cfg.Categories[ban.Reason]; cfg.Report && len(categories) > 0 {
		target := cmp.Or(path, ban.MatchedValue)
		comment := clip(ban.Reason+": "+target, 300)
		if _, err := service.Report(ctx, ip, categories, comment, time.Time{}); err != nil {
			slog.WarnContext(ctx, "scanner-guard: AbuseIPDB report failed", "error", err)
		}
	}
}

// Unban lifts every active ban of ip and returns how many rows were deleted.
func (g *ScannerGuard) Unban(ctx context.Context, ip string) (int64, error) {
	if addr, err := netip.ParseAddr(ip); err == nil {
		ip = addr.Unmap().String()
	}
	hash := g.HashIP(ctx, ip)
	deleted, err := model.Query[Ban]().WhereEq("ip_hash", hash).WhereGt("expires_at", time.Now().UTC()).Delete(ctx)
	if err != nil {
		return 0, err
	}
	c := g.Cache(ctx)
	for _, key := range []string{"ban", "raw-ip", "banning", "hits", "not-found", "not-banned"} {
		if err := c.Forget(ctx, prefix+":"+key+":"+hash); err != nil {
			return 0, err
		}
	}
	g.queueSync(ctx)
	return deleted, nil
}

// ActiveBans returns the active bans, newest first.
func (g *ScannerGuard) ActiveBans(ctx context.Context) ([]Ban, error) {
	return model.Query[Ban]().WhereGt("expires_at", time.Now().UTC()).OrderByDesc("id").Get(ctx)
}

// DenylistEntries is what the sinks get: valid static IPBlocklist entries (config + runtime)
// first, then one entry per actively banned IP with its latest expiry. Bans whose raw IP is gone
// (not in the cache, no StoreDetails) or that are now ignored are left out.
func (g *ScannerGuard) DenylistEntries(ctx context.Context) ([]DenylistEntry, error) {
	seen := map[string]bool{}
	var entries []DenylistEntry
	static, err := g.list(ctx, g.config.IPBlocklist, KindIP)
	if err != nil {
		return nil, err
	}
	for _, entry := range static {
		entry = strings.TrimSpace(entry)
		if _, ok := cidr(entry); ok && !seen[entry] {
			seen[entry] = true
			entries = append(entries, DenylistEntry{IP: entry, Reason: "static"})
		}
	}

	ignoreList, err := g.list(ctx, g.config.IPIgnore, KindIgnore)
	if err != nil {
		return nil, err
	}
	ignore := narrow(ignoreList)
	active, err := g.ActiveBans(ctx)
	if err != nil {
		return nil, err
	}
	latest := map[string]Ban{}
	for _, ban := range active {
		if kept, ok := latest[ban.IPHash]; !ok || ban.ExpiresAt.After(kept.ExpiresAt) {
			latest[ban.IPHash] = ban
		}
	}
	bans := slices.SortedFunc(maps.Values(latest), func(a, b Ban) int { return cmp.Compare(b.ID, a.ID) })
	c := g.Cache(ctx)
	for _, ban := range bans {
		raw, ok, err := c.Get[string](ctx, prefix+":raw-ip:"+ban.IPHash)
		if err != nil {
			return nil, err
		}
		if !ok && ban.IP != nil {
			raw = ban.IP.Value
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil || g.HashIP(ctx, addr.String()) != ban.IPHash {
			continue
		}
		if IPInList(addr, ignore) || seen[addr.String()] {
			continue
		}
		seen[addr.String()] = true
		expires := ban.ExpiresAt
		entries = append(entries, DenylistEntry{IP: addr.String(), Reason: sanitizeReason(ban.Reason), ExpiresAt: &expires})
	}
	return entries, nil
}

// SyncDenylist pushes the denylist to every sink, one sync at a time (cache lock). It returns the
// names of the sinks that failed; each failure is logged.
func (g *ScannerGuard) SyncDenylist(ctx context.Context) ([]string, error) {
	sinks := g.Sinks()
	if len(sinks) == 0 {
		return nil, nil
	}
	var failed []string
	// ponytail: a sync already running skips this one; it already reads the newest bans.
	_, err := g.Cache(ctx).Lock(prefix+":sync-denylist", time.Minute).Run(ctx, func(ctx context.Context) error {
		entries, err := g.DenylistEntries(ctx)
		if err != nil {
			return err
		}
		for _, sink := range sinks {
			if err := sink.Sync(ctx, entries); err != nil {
				slog.ErrorContext(ctx, "scanner-guard: sink sync failed", "sink", sink.Name(), "error", err)
				failed = append(failed, sink.Name())
			}
		}
		return nil
	})
	return failed, err
}

func (g *ScannerGuard) queueSync(ctx context.Context) {
	if len(g.Sinks()) == 0 {
		return
	}
	laravel.Background(ctx, func(ctx context.Context) error {
		_, err := g.SyncDenylist(ctx)
		return err
	})
}

// AggregateAndPrune folds the days from the oldest ban to yesterday into the daily stats (a
// day's counters only grow, so pruned bans don't lower them), then purges and prunes ban rows.
// With rebuild the days are recounted from the rows left. It returns how many rows were deleted.
func (g *ScannerGuard) AggregateAndPrune(ctx context.Context, rebuild bool) (int64, error) {
	today := date.Of(time.Now().UTC())
	oldest, err := model.Query[Ban]().OrderBy("banned_at").First(ctx)
	if err != nil && !db.IsNotFound(err) {
		return 0, err
	}
	if err == nil {
		for day := date.Of(oldest.BannedAt.UTC()); day.Before(today); day = day.AddDays(1) {
			if err := g.aggregateDay(ctx, day, rebuild); err != nil {
				return 0, err
			}
		}
	}
	if _, err := g.PruneSnapshots(ctx); err != nil {
		return 0, err
	}
	return g.prune(ctx, today)
}

func dayStart(d date.Date) time.Time {
	t, _ := time.Parse(time.DateOnly, d.String())
	return t
}

func (g *ScannerGuard) aggregateDay(ctx context.Context, day date.Date, rebuild bool) error {
	from := dayStart(day)
	bans, err := model.Query[Ban]().WhereGe("banned_at", from).WhereLt("banned_at", from.Add(days(1))).Get(ctx)
	if err != nil {
		return err
	}
	reasons, matched := Counts{}, Counts{}
	var hits int64
	for _, ban := range bans {
		reasons[ban.Reason]++
		matched[ban.MatchedValue]++
		hits += ban.HitCount
	}
	keys := slices.SortedFunc(maps.Keys(matched), func(a, b string) int {
		return cmp.Or(cmp.Compare(matched[b], matched[a]), cmp.Compare(a, b))
	})
	top := Counts{}
	for _, key := range keys[:min(len(keys), 10)] {
		top[key] = matched[key]
	}
	count := int64(len(bans))

	row, err := model.Query[BanDailyStat]().WhereEq("date", day).First(ctx)
	if err != nil && !db.IsNotFound(err) {
		return err
	}
	if err == nil {
		if !rebuild {
			count, hits = max(count, row.BansCount), max(hits, row.HitsTotal)
			if row.ReasonStats != nil {
				for key, n := range row.ReasonStats.V {
					reasons[key] = max(reasons[key], n)
				}
			}
			if row.TopMatchedValues != nil {
				for key, n := range row.TopMatchedValues.V {
					top[key] = max(top[key], n)
				}
			}
		}
		return model.Update(ctx, &row, db.Values{
			"bans_count": count, "hits_total": hits,
			"reason_stats": db.NewJSON(reasons), "top_matched_values": db.NewJSON(top),
		})
	}
	if count == 0 {
		return nil
	}
	reasonsJSON, topJSON := db.NewJSON(reasons), db.NewJSON(top)
	return model.Create(ctx, &BanDailyStat{Date: day, BansCount: count, HitsTotal: hits, ReasonStats: &reasonsJSON, TopMatchedValues: &topJSON})
}

func (g *ScannerGuard) prune(ctx context.Context, today date.Date) (int64, error) {
	cfg := g.config
	now, start := time.Now().UTC(), dayStart(today)
	escalating := len(cfg.Escalation) > 0
	var deleted int64

	if cfg.PurgeExpiredAfterDays >= 0 {
		// Only days already folded into the stats (before today).
		expired, err := model.Query[Ban]().WhereLe("expires_at", now.Add(-days(cfg.PurgeExpiredAfterDays))).
			WhereLt("banned_at", start).Get(ctx)
		if err != nil {
			return 0, err
		}
		keep := map[int64]bool{}
		if escalating {
			if keep, err = g.escalationKeepers(ctx); err != nil {
				return 0, err
			}
		}
		var ids []int64
		for _, ban := range expired {
			if !keep[ban.ID] {
				ids = append(ids, ban.ID)
			}
		}
		for chunk := range slices.Chunk(ids, 500) {
			n, err := model.Query[Ban]().WhereIn("id", chunk).Delete(ctx)
			if err != nil {
				return 0, err
			}
			deleted += n
		}
	}

	retention := cfg.RetentionDays
	if escalating {
		retention = max(retention, cfg.EscalationLookbackDays)
	}
	n, err := model.Query[Ban]().WhereLt("expires_at", now.Add(-days(retention))).WhereLt("banned_at", start).Delete(ctx)
	return deleted + n, err
}

// escalationKeepers is each IP's latest escalating ban inside the lookback: kept so escalation
// still sees it.
func (g *ScannerGuard) escalationKeepers(ctx context.Context) (map[int64]bool, error) {
	since := time.Now().UTC().Add(-days(g.config.EscalationLookbackDays))
	bans, err := model.Query[Ban]().WhereGe("banned_at", since).WhereIn("reason", g.config.EscalationReasons).Get(ctx)
	if err != nil {
		return nil, err
	}
	latest := map[string]Ban{}
	for _, ban := range bans {
		if kept, ok := latest[ban.IPHash]; !ok || ban.BannedAt.After(kept.BannedAt) {
			latest[ban.IPHash] = ban
		}
	}
	keep := map[int64]bool{}
	for _, ban := range latest {
		keep[ban.ID] = true
	}
	return keep, nil
}
