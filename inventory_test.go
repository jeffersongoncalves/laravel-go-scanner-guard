package scannerguard_test

import (
	"encoding/json"
	"testing"
	"time"

	"go.laravel.com/eventtest"
	"go.laravel.com/model"

	sg "github.com/jeffersongoncalves/laravel-go-scanner-guard"
)

func snapshot(source string, at time.Time, findings []map[string]any) map[string]any {
	return map[string]any{
		"schema": sg.SnapshotSchema, "source": source, "interval": 60, "collected_at": at.Format(time.RFC3339),
		"host":       map[string]any{"hostname": source + ".internal", "ips": []string{map[string]string{"web-2": "10.0.0.5", "db-1": "10.0.0.9"}[source], "127.0.0.1"}, "role": "app", "cpu_cores": 4},
		"metrics":    map[string]any{"cpu_pct": 12.5},
		"services":   []map[string]any{{"name": "nginx", "port": 443, "bind": "0.0.0.0", "version": "1.26"}, {"name": "redis", "port": 6379, "bind": "0.0.0.0"}},
		"systems":    []map[string]any{{"domain": "shop.test", "stack": "laravel", "aliases": []string{"www.shop.test"}}},
		"containers": []map[string]any{},
		"dependencies": []map[string]any{
			{"from": "shop.test", "to_ip": "10.0.0.9", "to_port": 3306, "kind": "mysql"},
			{"from": "shop.test", "to_ip": "8.8.8.8", "to_port": 53, "kind": "dns"},
			{"from": "worker", "to_ip": "127.0.0.1", "to_port": 6379, "kind": "redis"},
		},
		"findings": findings,
	}
}

func TestSnapshotsNormalizeIntoTheTopology(t *testing.T) {
	client := fleetApp(t, func(cfg *sg.Config) { cfg.IgnoreFindings = map[string][]string{"*": {"eol-os:*"}} })
	events := eventtest.New(client)
	ctx := client.Context()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	open := []map[string]any{
		{"id": "public-bind:redis:6379", "severity": "high", "title": "redis on every address"},
		{"id": "eol-os:ubuntu-18", "severity": "medium", "title": "old OS"},
	}

	signed(client, "/snapshots", "shared", snapshot("web-2", at, open)).AssertStatus(202)
	signed(client, "/snapshots", "shared", snapshot("db-1", at, []map[string]any{})).AssertStatus(202)
	// Older than the newest received: refused.
	signed(client, "/snapshots", "shared", snapshot("web-2", at.Add(-time.Minute), open)).AssertStatus(422)
	// Missing list = not "nothing there".
	bad := snapshot("web-2", at, open)
	delete(bad, "findings")
	signed(client, "/snapshots", "shared", bad).AssertStatus(422)

	m, err := sg.From(ctx).Topology(ctx, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if m.Summary.Servers != 2 || m.Summary.ExposedServices != 2 || m.Summary.SevereFindings != 1 || len(m.Findings) != 1 {
		t.Fatalf("summary = %+v, findings %+v", m.Summary, m.Findings)
	}
	edges := map[string]bool{}
	for _, e := range m.Edges {
		edges[e.From+">"+e.To] = true
	}
	for _, want := range []string{"web-2>db-1", "web-2>external:8.8.8.8", "web-2>web-2"} {
		if !edges[want] {
			t.Fatalf("edge %s missing: %+v", want, m.Edges)
		}
	}
	if len(m.Nodes) != 3 || m.Nodes[2].ID != "external:8.8.8.8" || m.Nodes[0].ID != "db-1" || m.Nodes[0].Status != "stale" || *m.Nodes[1].WorstSeverity != "high" {
		body, _ := json.Marshal(m.Nodes)
		t.Fatalf("nodes: %s", body)
	}
	// The first inventory is the baseline: no change rows, no opened alert.
	if n, _ := model.Query[sg.AgentInventoryChange]().Count(ctx); n != 0 {
		t.Fatalf("changes = %d", n)
	}
	events.AssertNotDispatched(func(sg.AgentFindingOpened) bool { return true })

	// Next snapshot: nginx upgraded, redis gone, a new critical finding, the high one closed.
	next := snapshot("web-2", at.Add(time.Minute), []map[string]any{{"id": "ssh-root", "severity": "critical", "title": "root login"}})
	next["services"] = []map[string]any{{"name": "nginx", "port": 443, "bind": "0.0.0.0", "version": "1.27"}}
	signed(client, "/snapshots", "shared", next).AssertStatus(202)

	changes, _ := model.Query[sg.AgentInventoryChange]().OrderBy("name").Get(ctx)
	if len(changes) != 2 || changes[0].Name != "nginx" || *changes[0].OldValue != "1.26" || *changes[0].NewValue != "1.27" ||
		changes[1].Name != "redis" || changes[1].NewValue != nil {
		t.Fatalf("changes = %+v", changes)
	}
	events.AssertDispatched(func(e sg.AgentFindingOpened) bool { return e.Finding.Key == "ssh-root" })
	m, _ = sg.From(ctx).Topology(ctx, "", "")
	if len(m.Resolved) != 1 || m.Resolved[0].Key != "public-bind:redis:6379" || m.Findings[0].Key != "ssh-root" {
		t.Fatalf("resolved = %+v, findings = %+v", m.Resolved, m.Findings)
	}

	// A panel mute hides a finding from the next snapshot on.
	if err := model.Create(ctx, &sg.FindingMute{Source: "web-2", Pattern: "ssh-*"}); err != nil {
		t.Fatal(err)
	}
	signed(client, "/snapshots", "shared", snapshot("web-2", at.Add(2*time.Minute), []map[string]any{{"id": "ssh-root", "severity": "critical", "title": "root login"}})).AssertStatus(202)
	if n, _ := model.Query[sg.AgentFinding]().WhereEq("key", "ssh-root").Count(ctx); n != 0 {
		t.Fatalf("muted finding stored")
	}
}
