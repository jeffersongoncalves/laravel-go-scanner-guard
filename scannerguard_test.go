package scannerguard_test

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/db"
	"go.laravel.com/db/sqlite"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	vf "github.com/jeffersongoncalves/laravel-go-visitor-fingerprint"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
)

func newApp(t *testing.T, configure ...func(cfg *sg.Config)) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Drivers:  []db.Driver{sqlite.Driver},
		Packages: []laravel.Package{vf.New(), sg.New(configure...)},
		Routes: laravel.Routes{Web: func(route *routing.Router, _ *config.Config) {
			route.Get("/", func(r *web.Request) *web.Response { return web.Text("home") })
		}},
	}, laraveltest.Env(map[string]string{"DATABASE_URL": "sqlite::memory:"}), laraveltest.RefreshDatabase)
}

const ua = "Mozilla/5.0"

func status(client *laraveltest.Client, path, ip, userAgent string) int {
	req := httptest.NewRequest("GET", "http://example.com"+path, nil)
	req.RemoteAddr = netip.AddrPortFrom(netip.MustParseAddr(ip), 1234).String()
	req.Header.Set("User-Agent", userAgent)
	return client.Do(req).Status
}

func TestScannerPathsBanAtTheThresholdAndUnbanLiftsIt(t *testing.T) {
	client := newApp(t)
	steps := []struct {
		path, ip string
		want     int
	}{
		{"/", "203.0.113.9", 200},
		{"/wp-login.php", "203.0.113.9", 404},
		{"/.env", "203.0.113.9", 404},
		{"/", "203.0.113.9", 200}, // 2 hits: not yet
		{"/WP-ADMIN/x", "203.0.113.9", 404},
		{"/", "203.0.113.9", 404}, // banned
		{"/", "203.0.113.10", 200},
	}
	for i, step := range steps {
		if got := status(client, step.path, step.ip, ua); got != step.want {
			t.Fatalf("step %d %s from %s = %d, want %d", i, step.path, step.ip, got, step.want)
		}
	}
	ctx := client.Context()
	bans, err := model.Query[sg.Ban]().Get(ctx)
	if err != nil || len(bans) != 1 || bans[0].Reason != "scanner_path" || bans[0].MatchedValue != "wp-admin*" ||
		bans[0].HitCount != 3 || bans[0].IP != nil {
		t.Fatalf("bans = %+v, %v", bans, err)
	}
	if n, err := sg.From(ctx).Unban(ctx, "203.0.113.9"); err != nil || n != 1 {
		t.Fatalf("unban = %d, %v", n, err)
	}
	if got := status(client, "/", "203.0.113.9", ua); got != 200 {
		t.Errorf("after unban = %d", got)
	}
}

func TestBlockAndIgnoreListsAndUserAgents(t *testing.T) {
	client := newApp(t, func(cfg *sg.Config) {
		cfg.IPBlocklist = []string{"198.51.100.0/24"}
		cfg.IPIgnore = []string{"192.0.2.7", "0.0.0.0/0"}
		cfg.UserAgentBlocklist.Patterns = []string{"*masscan*"}
		cfg.BanThreshold = 1
	})
	if got := status(client, "/", "198.51.100.20", ua); got != 404 {
		t.Errorf("blocklist = %d", got)
	}
	for range 3 {
		status(client, "/wp-login.php", "192.0.2.7", ua)
	}
	if got := status(client, "/", "192.0.2.7", ua); got != 200 {
		t.Errorf("ignored IP = %d", got)
	}
	if got := status(client, "/", "192.0.2.8", "MASSCAN/1.3"); got != 404 {
		t.Errorf("UA = %d", got)
	}
	if got := status(client, "/", "192.0.2.8", ua); got != 404 {
		t.Errorf("UA ban = %d", got)
	}

	ctx := client.Context()
	g := sg.From(ctx)
	if err := g.Block(ctx, sg.KindIP, "192.0.2.50", ""); err != nil {
		t.Fatal(err)
	}
	if err := g.Block(ctx, sg.KindIgnore, "192.0.2.8", ""); err != nil {
		t.Fatal(err)
	}
	reasons, _ := model.Query[sg.Ban]().Get(ctx)
	if len(reasons) != 1 || reasons[0].Reason != "user_agent" {
		t.Errorf("the ignored IP never got a ban: %+v", reasons)
	}
	if got := status(client, "/", "192.0.2.50", ua); got != 404 {
		t.Errorf("runtime block = %d", got)
	}
	if got := status(client, "/", "192.0.2.8", ua); got != 200 {
		t.Errorf("runtime ignore = %d", got)
	}
}

func TestNotFoundFloodsBan(t *testing.T) {
	client := newApp(t, func(cfg *sg.Config) { cfg.NotFoundThreshold = 3 })
	for range 3 {
		if got := status(client, "/nope", "203.0.113.20", ua); got != 404 {
			t.Fatal(got)
		}
	}
	if got := status(client, "/", "203.0.113.20", ua); got != 404 {
		t.Errorf("flood ban = %d", got)
	}
	ban, err := model.Query[sg.Ban]().First(client.Context())
	if err != nil || ban.Reason != "not_found_flood" || ban.MatchedValue != "404" {
		t.Errorf("ban = %+v, %v", ban, err)
	}
}

func TestEscalationAndStoreDetails(t *testing.T) {
	client := newApp(t, func(cfg *sg.Config) {
		cfg.Escalation = []time.Duration{time.Minute, 10 * time.Minute}
		cfg.StoreDetails = true
	})
	ctx := client.Context()
	g := sg.From(ctx)
	var got []string
	for range 3 {
		ban, err := g.Ban(ctx, sg.BanRequest{IP: "203.0.113.30", Reason: "scanner_path", MatchedValue: "wp-login*", Path: "wp-login.php?a=1"})
		if err != nil || ban == nil {
			t.Fatalf("ban = %v, %v", ban, err)
		}
		got = append(got, ban.ExpiresAt.Sub(ban.BannedAt).String()+"#"+string(rune('0'+*ban.Offense)))
		if ban.IP.Value != "203.0.113.30" || ban.Path.Value != "wp-login.php" {
			t.Errorf("details = %s %s", ban.IP.Value, ban.Path.Value)
		}
		// The claim stops a second ban in the same burst; clear it for the next offense.
		if err := g.Cache(ctx).Forget(ctx, "scanner-guard:banning:"+ban.IPHash); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(got, []string{"1m0s#1", "10m0s#2", "10m0s#3"}) {
		t.Errorf("offenses = %v", got)
	}
	stored, err := model.Query[sg.Ban]().First(ctx)
	if err != nil || stored.IP == nil || stored.IP.Value != "203.0.113.30" {
		t.Errorf("stored = %+v, %v", stored, err)
	}
	if ban, err := g.Ban(ctx, sg.BanRequest{IP: "203.0.113.30", Reason: "manual", MatchedValue: "x"}); err != nil || ban == nil {
		t.Errorf("manual ban = %v, %v", ban, err)
	}
}

type recorder struct {
	mu   sync.Mutex
	runs [][]sg.DenylistEntry
}

func (*recorder) Name() string { return "recorder" }
func (r *recorder) Sync(_ context.Context, entries []sg.DenylistEntry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.runs = append(r.runs, entries)
	return nil
}

func TestSinksGetStaticEntriesThenBans(t *testing.T) {
	rec := &recorder{}
	client := newApp(t, func(cfg *sg.Config) {
		cfg.IPBlocklist = []string{"198.51.100.0/24", "nope"}
		cfg.SyncOnBan = false
		cfg.Sinks = []sg.DenylistSink{rec}
	})
	ctx := client.Context()
	g := sg.From(ctx)
	for _, req := range []sg.BanRequest{
		{IP: "203.0.113.40", Reason: "scanner_path", MatchedValue: "x"},
		{IP: "::ffff:203.0.113.41", Reason: "user agent!", MatchedValue: "x"},
	} {
		if _, err := g.Ban(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	if failed, err := g.SyncDenylist(ctx); err != nil || len(failed) > 0 {
		t.Fatalf("sync = %v, %v", failed, err)
	}
	if len(rec.runs) != 1 {
		t.Fatalf("runs = %d", len(rec.runs))
	}
	var lines []string
	for _, e := range rec.runs[0] {
		lines = append(lines, e.IP+" "+e.Reason+" "+map[bool]string{true: "expires", false: "-"}[e.ExpiresAt != nil])
	}
	want := []string{"198.51.100.0/24 static -", "203.0.113.41 useragent expires", "203.0.113.40 scanner_path expires"}
	if !slices.Equal(lines, want) {
		t.Errorf("lines = %v", lines)
	}
}

func TestAggregateFoldsDaysAndPrunes(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	day := func(n int) time.Time { return time.Now().UTC().Add(-time.Duration(n) * 24 * time.Hour) }
	for _, row := range []struct {
		ago    int
		reason string
	}{{3, "scanner_path"}, {3, "scanner_path"}, {3, "user_agent"}, {200, "manual"}} {
		ban := sg.Ban{IPHash: "h" + row.reason, Reason: row.reason, MatchedValue: "wp-login*", HitCount: 3,
			BannedAt: day(row.ago), ExpiresAt: day(row.ago).Add(time.Minute)}
		if err := model.Create(ctx, &ban); err != nil {
			t.Fatal(err)
		}
	}
	g := sg.From(ctx)
	if n, err := g.AggregateAndPrune(ctx, false); err != nil || n != 4 {
		t.Fatalf("deleted = %d, %v", n, err)
	}
	if n, _ := model.Query[sg.Ban]().Count(ctx); n != 0 {
		t.Errorf("bans left = %d", n)
	}
	stats, err := model.Query[sg.BanDailyStat]().Get(ctx)
	if err != nil || len(stats) != 2 {
		t.Fatalf("stats = %+v, %v", stats, err)
	}
	busy := stats[slices.IndexFunc(stats, func(s sg.BanDailyStat) bool { return s.BansCount == 3 })]
	if busy.HitsTotal != 9 || busy.ReasonStats.V["scanner_path"] != 2 || busy.TopMatchedValues.V["wp-login*"] != 3 {
		t.Errorf("busy = %+v", busy)
	}
	// Rows are gone: a second run keeps the counters.
	if _, err := g.AggregateAndPrune(ctx, false); err != nil {
		t.Fatal(err)
	}
	again, _ := model.Query[sg.BanDailyStat]().Get(ctx)
	if !slices.ContainsFunc(again, func(s sg.BanDailyStat) bool { return s.BansCount == 3 }) {
		t.Errorf("again = %+v", again)
	}
}

func TestHelpers(t *testing.T) {
	list := []string{"185.177.72.0/24", "2001:db8::/32", "bogus", "10.0.0.1"}
	for ip, want := range map[string]bool{"185.177.72.69": true, "::ffff:185.177.72.1": true, "2001:db8::1": true,
		"10.0.0.1": true, "185.177.73.1": false} {
		if sg.IPInList(netip.MustParseAddr(ip), list) != want {
			t.Errorf("%s", ip)
		}
	}
	if sg.Comment(sg.DenylistEntry{Reason: "static"}) != "# static" {
		t.Error("comment")
	}

	dir := t.TempDir()
	path, pending := filepath.Join(dir, "deny.conf"), filepath.Join(dir, "deny.conf.reload")
	if err := sg.SyncFile(path, "a\n", "exit 3"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "a\n" {
		t.Error("not written")
	}
	if _, err := os.Stat(pending); err != nil {
		t.Error("failed reload stays pending")
	}
	if err := sg.SyncFile(path, "a\n", "exit 0"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pending); err == nil {
		t.Error("unchanged file still retries the reload")
	}
}
