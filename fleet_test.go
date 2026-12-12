package scannerguard_test

import (
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/eventtest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/model"
	"go.laravel.com/webtest"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
)

func fleetApp(t *testing.T, configure ...func(cfg *sg.Config)) *laraveltest.Client {
	t.Helper()
	return newApp(t, append([]func(cfg *sg.Config){func(cfg *sg.Config) {
		cfg.Server = true
		cfg.Secret = "shared"
		cfg.Secrets = map[string]string{"web-1": "own-secret"}
		cfg.StoreDetails = true
	}}, configure...)...)
}

func signed(client *laraveltest.Client, path, secret string, payload any) *webtest.Response {
	body, _ := json.Marshal(payload)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req := httptest.NewRequest("POST", "http://example.com/scanner-guard/bans"+path, strings.NewReader(string(body)))
	req.RemoteAddr = "198.51.100.7:4000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", ua)
	req.Header.Set("X-Timestamp", ts)
	req.Header.Set("X-Signature", sg.Sign(ts, string(body), secret))
	return client.Do(req)
}

func TestForwardedBanIsSignedOnceAndPerSourceSecret(t *testing.T) {
	client := fleetApp(t)
	now := time.Now().UTC()
	ban := map[string]any{"ip": "203.0.113.50", "reason": "ssh_bruteforce", "matched_value": "sshd", "hit_count": 5,
		"banned_at": now.Format(time.RFC3339), "expires_at": now.Add(time.Hour).Format(time.RFC3339), "source": "web-1",
		"evidence": []string{"GET /x host=Shop.Example.com:443", "GET /y host=shop.example.com"}}

	signed(client, "", "shared", ban).AssertForbidden() // web-1 must use its own secret
	res := signed(client, "", "own-secret", ban)
	res.AssertCreated()
	ctx := client.Context()
	row, err := model.Query[sg.Ban]().First(ctx)
	if err != nil || *row.Source != "web-1" || *row.Host != "shop.example.com" || len(row.Evidence.Value) != 2 {
		t.Fatalf("ban = %+v, %v", row, err)
	}

	// The same signature again is a replay.
	ban["source"] = "web-2"
	body, _ := json.Marshal(ban)
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	for i, want := range []int{201, 409} {
		req := httptest.NewRequest("POST", "http://example.com/scanner-guard/bans", strings.NewReader(string(body)))
		req.Header.Set("X-Timestamp", ts)
		req.Header.Set("X-Signature", sg.Sign(ts, string(body), "shared"))
		if got := client.Do(req).Status; got != want {
			t.Fatalf("attempt %d = %d, want %d", i, got, want)
		}
	}
	stale := strconv.FormatInt(time.Now().Add(-time.Hour).Unix(), 10)
	req := httptest.NewRequest("POST", "http://example.com/scanner-guard/bans", strings.NewReader(string(body)))
	req.Header.Set("X-Timestamp", stale)
	req.Header.Set("X-Signature", sg.Sign(stale, string(body), "shared"))
	client.Do(req).AssertForbidden()
}

func TestHeartbeatPullAndDiagnosis(t *testing.T) {
	client := fleetApp(t, func(cfg *sg.Config) {
		cfg.FleetRules = map[string]sg.FleetRule{"bad_request": {Threshold: 5, Window: time.Hour}}
	})
	ctx := client.Context()
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ok(model.Create(ctx, &sg.AgentRule{Name: "ssh", Threshold: 3, Window: "10m", Ban: "1d, 7d"}))
	ok(model.Create(ctx, &sg.AgentRule{Name: "broken", Threshold: 3, Window: "forever", Ban: "1d"}))
	ok(model.Create(ctx, &sg.AgentNginxRule{Name: "cms", Enabled: true, Except: &db.JSON[[]string]{V: []string{"db-1"}}}))

	heartbeat := func(source string, hits map[string]int) {
		signed(client, "/heartbeat", "shared", map[string]any{"source": source, "version": "2.19.0", "rules": []string{"ssh"},
			"active_bans": 2, "os": "Ubuntu 24.04", "addresses": []string{"10.0.0.5"}, "matches": map[string]int{"ssh": 4},
			"hits": map[string]any{"bad_request": hits}}).AssertNoContent()
	}
	heartbeat("app-1", map[string]int{"203.0.113.77": 3})
	heartbeat("app-2", map[string]int{"203.0.113.77": 2})

	agent, err := model.Query[sg.Agent]().WhereEq("source", "app-1").First(ctx)
	ok(err)
	if *agent.Version != "2.19.0" || *agent.EgressIP != "198.51.100.7" || *agent.PublicIP != "198.51.100.7" || agent.ActiveBans != 2 {
		t.Errorf("agent = %+v", agent)
	}
	fleet, err := model.Query[sg.Ban]().WhereEq("source", "fleet").First(ctx)
	ok(err)
	if fleet.Reason != "bad_request" || fleet.HitCount != 5 || !strings.Contains(fleet.Evidence.Value[0], "app-1 3, app-2 2") ||
		fleet.ExpiresAt.Sub(fleet.BannedAt).Round(time.Hour) != 24*time.Hour {
		t.Errorf("fleet ban = %+v %v", fleet, fleet.Evidence.Value)
	}
	metric, err := model.Query[sg.AgentMetric]().WhereEq("source", "app-1").First(ctx)
	ok(err)
	if metric.Matches != 4 {
		t.Errorf("matches = %d", metric.Matches)
	}

	g := sg.From(ctx)
	_, err = g.RequestAgentUpdate(ctx, []string{"app-1"}, "2.20.0")
	ok(err)
	diagnoses, err := g.RequestDiagnosis(ctx, "2001:0db8::0001", []string{"app-1", "app-1"}, 30, "admin")
	ok(err)
	if len(diagnoses) != 1 || diagnoses[0].IP.Value != "2001:db8::1" {
		t.Fatalf("diagnoses = %+v", diagnoses)
	}

	ts := strconv.FormatInt(time.Now().Unix(), 10)
	req := httptest.NewRequest("GET", "http://example.com/scanner-guard/bans", nil)
	req.Header.Set("X-Source", "app-1")
	req.Header.Set("X-Timestamp", ts)
	signature := sg.Sign(ts, "app-1", "shared")
	req.Header.Set("X-Signature", signature)
	res := client.Do(req).AssertOK()
	if want := sg.SignResponse(res.Header.Get("X-Timestamp"), signature, "app-1", res.Body, "shared"); res.Header.Get("X-Signature") != want {
		t.Error("response signature mismatch")
	}
	var list struct {
		Bans        []sg.DenylistBan               `json:"bans"`
		AgentRules  map[string]sg.AgentRulePayload `json:"agent_rules"`
		NginxRules  []string                       `json:"nginx_rules"`
		Diagnostics []sg.DueDiagnosis              `json:"diagnostics"`
		Offenses    []sg.FleetOffense              `json:"offenses"`
		Update      map[string]string              `json:"update"`
	}
	ok(json.Unmarshal([]byte(res.Body), &list))
	if len(list.Bans) != 1 || list.Bans[0].IP != "203.0.113.77" || len(list.AgentRules) != 1 ||
		list.AgentRules["ssh"].Window != 600 || len(list.NginxRules) != 1 || len(list.Diagnostics) != 1 ||
		list.Update["version"] != "2.20.0" || len(list.Offenses) != 1 || list.Offenses[0].Offense != 1 {
		t.Fatalf("denylist = %+v", list)
	}

	signed(client, "/diagnostics", "shared", map[string]any{"source": "app-2", "id": diagnoses[0].ID, "report": "x"}).AssertNotFound()
	signed(client, "/diagnostics", "shared", map[string]any{"source": "app-1", "id": diagnoses[0].ID, "report": "all clear"}).AssertCreated()
	done, err := model.Find[sg.AgentDiagnosis](ctx, diagnoses[0].ID)
	ok(err)
	if done.Status() != "done" || done.Report.Value != "all clear" {
		t.Errorf("diagnosis = %+v", done)
	}
}

func TestAgentEventsFingerprintFirstSeen(t *testing.T) {
	client := fleetApp(t)
	events := eventtest.New(client)
	event := map[string]any{"source": "app-1", "rule": "ssh_login", "ip": "203.0.113.5", "fields": map[string]string{"user": "root", "bad-name": "x"},
		"line": "Accepted publickey for root from <ip>", "at": time.Now().UTC().Format(time.RFC3339)}
	signed(client, "/events", "shared", event).AssertCreated()
	time.Sleep(1100 * time.Millisecond) // a new timestamp, so a new signature
	signed(client, "/events", "shared", event).AssertCreated()
	rows, err := model.Query[sg.AgentEvent]().OrderBy("id").Get(client.Context())
	if err != nil || len(rows) != 2 || !rows[0].FirstSeen || rows[1].FirstSeen || len(rows[0].Fields.V) != 1 || rows[0].Line.Value == "" {
		t.Fatalf("events = %+v, %v", rows, err)
	}
	events.AssertDispatchedTimes[sg.AgentEventRecorded](2)
}

func TestAgentRulePayloadLimits(t *testing.T) {
	if p, ok := (sg.AgentRule{Threshold: 5, Window: "1h", Ban: "1d,7d"}).Payload(); !ok || p.Window != 3600 || p.Ban[1] != 604800 {
		t.Errorf("payload = %+v %v", p, ok)
	}
	for _, r := range []sg.AgentRule{{Threshold: 0, Window: "1h", Ban: "1d"}, {Threshold: 5, Window: "31d", Ban: "1d"}, {Threshold: 5, Window: "1h", Ban: "400d"}} {
		if _, ok := r.Payload(); ok {
			t.Errorf("%+v accepted", r)
		}
	}
}
