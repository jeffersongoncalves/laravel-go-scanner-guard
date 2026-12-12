package scannerguard

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"go.laravel.com/model"
	"go.laravel.com/web"
)

// ResolvedDays is how far back Topology's resolved findings go.
const ResolvedDays = 30

// TopologyNode is a server of the fleet, or an "external:<ip>" a dependency points to.
type TopologyNode struct {
	ID             string             `json:"id"`
	Type           string             `json:"type"` // server, external, filtered
	Hostname       *string            `json:"hostname"`
	IP             *string            `json:"ip"`
	IPs            []string           `json:"ips"`
	PublicIP       *string            `json:"public_ip"`
	PublicIPs      []string           `json:"public_ips"`
	EgressIP       *string            `json:"egress_ip"`
	Group          *string            `json:"group"`
	Tags           []string           `json:"tags"`
	Role           *string            `json:"role"`
	OS             *string            `json:"os"`
	CPUCores       *int               `json:"cpu_cores"`
	MemGB          *float64           `json:"mem_gb"`
	Metrics        map[string]float64 `json:"metrics"`
	Status         string             `json:"status"` // online, stale, external
	CollectedAt    *time.Time         `json:"collected_at"`
	LastSnapshotAt *time.Time         `json:"last_snapshot_at"`
	AgentVersion   *string            `json:"agent_version"`
	Services       []TopologyService  `json:"services"`
	Systems        []TopologySystem   `json:"systems"`
	WorstSeverity  *string            `json:"worst_severity"`
}

// TopologyService is a service of a node.
type TopologyService struct {
	AgentService
	Exposed bool `json:"exposed"`
}

// TopologySystem is a site of a node.
type TopologySystem struct {
	Domain  *string  `json:"domain"`
	Root    *string  `json:"root"`
	Stack   *string  `json:"stack"`
	Aliases []string `json:"aliases"`
}

// TopologyEdge groups dependencies by source server, target, kind and port.
type TopologyEdge struct {
	From         string   `json:"from"`
	To           string   `json:"to"`
	Kind         *string  `json:"kind"`
	Port         int      `json:"port"`
	SystemsCount int      `json:"systems_count"`
	Systems      []string `json:"systems"` // the sites or processes using it
}

// TopologyFinding is a current finding, worst first.
type TopologyFinding struct {
	Server      string    `json:"server"`
	Hostname    *string   `json:"hostname"`
	Key         string    `json:"key"`
	Severity    string    `json:"severity"`
	Title       string    `json:"title"`
	Evidence    *string   `json:"evidence"`
	FirstSeenAt time.Time `json:"first_seen_at"`
}

// ResolvedFinding is a finding that went away in the last ResolvedDays.
type ResolvedFinding struct {
	Server   string     `json:"server"`
	Key      string     `json:"key"`
	Severity string     `json:"severity"`
	Title    string     `json:"title"`
	OpenedAt time.Time  `json:"opened_at"`
	ClosedAt *time.Time `json:"closed_at"`
}

// TopologySummary counts the shown servers.
type TopologySummary struct {
	Servers         int `json:"servers"`
	Systems         int `json:"systems"`
	ExposedServices int `json:"exposed_services"`
	SevereFindings  int `json:"severe_findings"`
}

// TopologyMap is the fleet map: what TopologyHandler returns as JSON.
type TopologyMap struct {
	Summary  TopologySummary   `json:"summary"`
	Nodes    []TopologyNode    `json:"nodes"`
	Edges    []TopologyEdge    `json:"edges"`
	Findings []TopologyFinding `json:"findings"`
	Resolved []ResolvedFinding `json:"resolved"`
}

func severityRank(s string) int {
	if i := slices.Index(Severities, s); i >= 0 {
		return i
	}
	return len(Severities)
}

func byAgent[T any](ctx context.Context, ids []int64, agentID func(T) int64) (map[int64][]T, error) {
	out := map[int64][]T{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := model.Query[T]().WhereIn("agent_id", ids).OrderBy("id").Get(ctx)
	for _, row := range rows {
		out[agentID(row)] = append(out[agentID(row)], row)
	}
	return out, err
}

// Topology builds the fleet map from the normalized inventory: servers that sent a snapshot,
// optionally only one group or tag ("" = all).
func (g *ScannerGuard) Topology(ctx context.Context, group, tag string) (TopologyMap, error) {
	m := TopologyMap{Nodes: []TopologyNode{}, Edges: []TopologyEdge{}, Findings: []TopologyFinding{}, Resolved: []ResolvedFinding{}}
	all, err := model.Query[Agent]().WhereNotNull("inventory_at").OrderBy("source").Get(ctx)
	if err != nil {
		return m, err
	}
	sources := map[int64]string{}
	var agents []Agent
	for _, a := range all {
		sources[a.ID] = a.Source
		if (group == "" || (a.Group != nil && *a.Group == group)) && (tag == "" || (a.Tags != nil && slices.Contains(a.Tags.V, tag))) {
			agents = append(agents, a)
		}
	}
	ids := make([]int64, len(agents))
	shown := map[string]bool{}
	for i, a := range agents {
		ids[i] = a.ID
		shown[a.Source] = true
	}
	ips, err := byAgent(ctx, ids, func(r AgentIP) int64 { return r.AgentID })
	if err != nil {
		return m, err
	}
	services, err := byAgent(ctx, ids, func(r AgentService) int64 { return r.AgentID })
	if err != nil {
		return m, err
	}
	systems, err := byAgent(ctx, ids, func(r AgentSystem) int64 { return r.AgentID })
	if err != nil {
		return m, err
	}
	findings, err := byAgent(ctx, ids, func(r AgentFinding) int64 { return r.AgentID })
	if err != nil {
		return m, err
	}
	deps, err := byAgent(ctx, ids, func(r AgentDependency) int64 { return r.AgentID })
	if err != nil {
		return m, err
	}

	type edgeKey struct {
		from, to, kind string
		port           int
	}
	edges := map[edgeKey]*TopologyEdge{}
	var edgeOrder []edgeKey
	var externals []TopologyNode
	externalSeen := map[string]bool{}
	m.Summary.Servers = len(agents)
	for _, a := range agents {
		m.Summary.Systems += len(systems[a.ID])
		node := TopologyNode{ID: a.Source, Type: "server", Hostname: a.Hostname, IPs: []string{}, PublicIP: a.PublicIP,
			PublicIPs: g.AgentPublicIPs(a), EgressIP: a.EgressIP, Group: a.Group, Tags: []string{}, Role: a.Role, OS: a.OS,
			CPUCores: a.CPUCores, MemGB: a.MemGB, Status: "online", CollectedAt: a.InventoryAt, LastSnapshotAt: a.SnapshotAt,
			AgentVersion: a.Version, Services: []TopologyService{}, Systems: []TopologySystem{}}
		if g.IsInventoryStale(a) {
			node.Status = "stale"
		}
		if a.Tags != nil {
			node.Tags = nonNil(a.Tags.V)
		}
		if a.Metrics != nil {
			node.Metrics = a.Metrics.V
		}
		for _, ip := range ips[a.ID] {
			node.IPs = append(node.IPs, ip.IP)
		}
		if len(node.IPs) > 0 {
			node.IP = &node.IPs[0]
		}
		for _, s := range services[a.ID] {
			node.Services = append(node.Services, TopologyService{AgentService: s, Exposed: s.IsExposed()})
			if s.IsExposed() {
				m.Summary.ExposedServices++
			}
		}
		for _, s := range systems[a.ID] {
			sys := TopologySystem{Domain: s.Domain, Root: s.Root, Stack: s.Stack, Aliases: []string{}}
			if s.Aliases != nil {
				sys.Aliases = nonNil(s.Aliases.V)
			}
			node.Systems = append(node.Systems, sys)
		}
		worst := len(Severities)
		for _, f := range findings[a.ID] {
			worst = min(worst, severityRank(f.Severity))
			if slices.Contains(SevereSeverities, f.Severity) {
				m.Summary.SevereFindings++
			}
			m.Findings = append(m.Findings, TopologyFinding{Server: a.Source, Hostname: a.Hostname, Key: f.Key,
				Severity: f.Severity, Title: f.Title, Evidence: f.Evidence, FirstSeenAt: f.FirstSeenAt})
		}
		if worst < len(Severities) {
			node.WorstSeverity = &Severities[worst]
		}
		m.Nodes = append(m.Nodes, node)

		for _, d := range deps[a.ID] {
			to := "external:" + d.ToIP
			resolved := false
			if d.TargetAgentID != nil {
				if src, ok := sources[*d.TargetAgentID]; ok {
					to, resolved = src, true
				}
			}
			key := edgeKey{a.Source, to, deref(d.Kind), d.ToPort}
			if edges[key] == nil {
				edges[key] = &TopologyEdge{From: a.Source, To: to, Kind: d.Kind, Port: d.ToPort, Systems: []string{}}
				edgeOrder = append(edgeOrder, key)
			}
			if !slices.Contains(edges[key].Systems, d.From) {
				edges[key].Systems = append(edges[key].Systems, d.From)
			}
			if (!resolved || !shown[to]) && !externalSeen[to] {
				externalSeen[to] = true
				ext := externalNode(d.ToIP)
				if resolved { // a server of the fleet the filter leaves out
					ext.Type, ext.ID, ext.Hostname = "filtered", to, &to
				}
				externals = append(externals, ext)
			}
		}
	}
	for _, key := range edgeOrder {
		e := edges[key]
		e.SystemsCount = len(e.Systems)
		m.Edges = append(m.Edges, *e)
	}
	m.Nodes = append(m.Nodes, externals...)
	slices.SortStableFunc(m.Findings, func(a, b TopologyFinding) int {
		return cmp.Or(cmp.Compare(severityRank(a.Severity), severityRank(b.Severity)), cmp.Compare(a.Server, b.Server), cmp.Compare(a.Key, b.Key))
	})
	if len(ids) > 0 {
		history, err := model.Query[AgentFindingHistory]().WhereIn("agent_id", ids).
			WhereGe("closed_at", time.Now().UTC().AddDate(0, 0, -ResolvedDays)).OrderByDesc("closed_at").Limit(200).Get(ctx)
		if err != nil {
			return m, err
		}
		for _, h := range history {
			m.Resolved = append(m.Resolved, ResolvedFinding{Server: sources[h.AgentID], Key: h.Key, Severity: h.Severity,
				Title: h.Title, OpenedAt: h.OpenedAt, ClosedAt: h.ClosedAt})
		}
	}
	return m, nil
}

func externalNode(ip string) TopologyNode {
	role := "external"
	return TopologyNode{ID: "external:" + ip, Type: "external", IP: &ip, IPs: []string{ip}, PublicIPs: []string{},
		Tags: []string{}, Role: &role, Status: "external", Services: []TopologyService{}, Systems: []TopologySystem{}}
}

// TopologyHandler answers the fleet map as JSON (?group=, ?tag=). It holds the layout of your
// infrastructure: mount it behind your own authentication.
func TopologyHandler(r *web.Request) *web.Response {
	m, err := From(r).Topology(r, r.URL.Query().Get("group"), r.URL.Query().Get("tag"))
	if err != nil {
		return web.Fail(err)
	}
	return web.JSON(m)
}

func (g *ScannerGuard) snapshotHandler(r *web.Request) *web.Response {
	var in Snapshot
	if res := g.verified(r, &in); res != nil {
		return res
	}
	if err := in.Validate(); err != nil {
		return invalid("%v", err)
	}
	if _, err := g.RecordSnapshot(r, in, r.IP()); err != nil {
		if errors.As(err, new(SnapshotError)) {
			return invalid("%v", err)
		}
		return web.Fail(err)
	}
	return web.NoContent().WithStatus(http.StatusAccepted)
}
