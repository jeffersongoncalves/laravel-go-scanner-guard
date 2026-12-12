package scannerguard

import (
	"cmp"
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/event"
	"go.laravel.com/httpclient"
	"go.laravel.com/model"
	"go.laravel.com/queue"
)

// SnapshotSchema is the snapshot format this package reads.
const SnapshotSchema = "scanner-guard/snapshot@1"

// Finding severities, worst first.
var (
	Severities       = []string{"critical", "high", "medium", "low"}
	SevereSeverities = []string{"critical", "high"}
)

// Inventory change kinds.
const (
	ChangeService   = "service"
	ChangeSite      = "site"
	ChangeAlias     = "alias"
	ChangeContainer = "container"
)

// Snapshot is a full server snapshot from scanner-guard-agent 2.13.0+.
type Snapshot struct {
	Schema string `json:"schema"`
	Source string `json:"source"`
	Agent  *struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"agent,omitempty"`
	Interval     *int                 `json:"interval,omitempty"`
	CollectedAt  string               `json:"collected_at"`
	Host         SnapshotHost         `json:"host"`
	Metrics      map[string]float64   `json:"metrics,omitempty"`
	Services     []SnapshotService    `json:"services"`
	Systems      []SnapshotSystem     `json:"systems"`
	Containers   *[]SnapshotContainer `json:"containers,omitempty"` // nil: an agent older than 2.23.0
	Dependencies []SnapshotDependency `json:"dependencies"`
	Findings     []SnapshotFinding    `json:"findings"`
}

// SnapshotHost is the server itself.
type SnapshotHost struct {
	Hostname string   `json:"hostname"`
	IPs      []string `json:"ips"`
	Role     string   `json:"role,omitempty"`
	OS       string   `json:"os,omitempty"`
	CPUCores *int     `json:"cpu_cores,omitempty"`
	MemGB    *float64 `json:"mem_gb,omitempty"`
}

// SnapshotService is a listening service.
type SnapshotService struct {
	Name     string `json:"name"`
	Protocol string `json:"protocol,omitempty"`
	Port     *int   `json:"port,omitempty"`
	Bind     string `json:"bind,omitempty"`
	Version  string `json:"version,omitempty"`
	Manager  string `json:"manager,omitempty"`
	Firewall string `json:"firewall,omitempty"`
}

// SnapshotSystem is a site (vhost) or a worker.
type SnapshotSystem struct {
	Domain  string    `json:"domain,omitempty"`
	Root    string    `json:"root,omitempty"`
	Stack   string    `json:"stack,omitempty"`
	Aliases *[]string `json:"aliases,omitempty"`
}

// SnapshotContainer is a Docker container.
type SnapshotContainer struct {
	Name    string `json:"name"`
	Image   string `json:"image,omitempty"`
	Version string `json:"version,omitempty"`
	State   string `json:"state,omitempty"`
	Status  string `json:"status,omitempty"`
	Ports   string `json:"ports,omitempty"`
	Project string `json:"project,omitempty"`
}

// SnapshotDependency is a connection from a site or process to another address.
type SnapshotDependency struct {
	From       string `json:"from"`
	ToIP       string `json:"to_ip"`
	ToPort     int    `json:"to_port"`
	Kind       string `json:"kind,omitempty"`
	DetectedBy string `json:"detected_by,omitempty"`
}

// SnapshotFinding is a problem the agent found, with a stable id.
type SnapshotFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Evidence string `json:"evidence,omitempty"`
}

// Validate checks a snapshot like the PHP request: every list present, each value in range.
func (s Snapshot) Validate() error {
	fail := func(format string, args ...any) error { return fmt.Errorf(format, args...) }
	switch {
	case s.Schema != SnapshotSchema:
		return fail("unknown schema %q", s.Schema)
	case !validSource(s.Source):
		return fail("invalid source")
	case s.Interval != nil && (*s.Interval < 10 || *s.Interval > 86400):
		return fail("interval out of range")
	case s.Host.Hostname == "" || len(s.Host.Hostname) > 255 || len(s.Host.IPs) > 64 || len(s.Host.Role) > 30:
		return fail("invalid host")
	case s.Services == nil || s.Systems == nil || s.Dependencies == nil || s.Findings == nil || s.Host.IPs == nil:
		return fail("services, systems, dependencies, findings and host.ips are required, even empty")
	case len(s.Services) > 1000 || len(s.Systems) > 1000 || len(s.Dependencies) > 5000 || len(s.Findings) > 1000:
		return fail("too many entries")
	}
	for _, ip := range s.Host.IPs {
		if !validIP(ip) {
			return fail("host.ips: %q is not an IP", ip)
		}
	}
	for _, sv := range s.Services {
		if sv.Name == "" || len(sv.Name) > 100 || (sv.Protocol != "" && sv.Protocol != "tcp" && sv.Protocol != "udp") ||
			(sv.Port != nil && (*sv.Port < 0 || *sv.Port > 65535)) || (sv.Bind != "" && !validIP(sv.Bind)) {
			return fail("invalid service %q", sv.Name)
		}
	}
	if s.Containers != nil {
		if len(*s.Containers) > 500 {
			return fail("too many containers")
		}
		for _, c := range *s.Containers {
			if c.Name == "" || len(c.Name) > 255 {
				return fail("invalid container")
			}
		}
	}
	for _, d := range s.Dependencies {
		if d.From == "" || !validIP(d.ToIP) || d.ToPort < 1 || d.ToPort > 65535 {
			return fail("invalid dependency %q", d.From)
		}
	}
	seen := map[string]bool{}
	for _, f := range s.Findings {
		if f.ID == "" || len(f.ID) > 150 || seen[f.ID] || !slices.Contains(Severities, f.Severity) || f.Title == "" || len(f.Evidence) > 2000 {
			return fail("invalid finding %q", f.ID)
		}
		seen[f.ID] = true
	}
	return nil
}

// AgentSnapshot is a snapshot as received, kept SnapshotRetentionDays.
type AgentSnapshot struct {
	ID          int64             `json:"id"`
	AgentID     int64             `json:"agent_id"`
	Schema      string            `json:"schema"`
	CollectedAt time.Time         `json:"collected_at"`
	Payload     db.JSON[Snapshot] `json:"payload"`
	CreatedAt   time.Time         `json:"created_at"`
	UpdatedAt   time.Time         `json:"updated_at"`
}

func (AgentSnapshot) TableName() string { return "scanner_guard_agent_snapshots" }

// AgentIP is an address of a server.
type AgentIP struct {
	ID      int64  `json:"id"`
	AgentID int64  `json:"agent_id"`
	IP      string `json:"ip" db:"ip"`
}

func (AgentIP) TableName() string { return "scanner_guard_agent_ips" }

// AgentService is a listening service of a server.
type AgentService struct {
	ID       int64   `json:"id"`
	AgentID  int64   `json:"agent_id"`
	Name     string  `json:"name"`
	Protocol string  `json:"protocol"`
	Port     *int    `json:"port"`
	Bind     *string `json:"bind"`
	Version  *string `json:"version"`
	Manager  *string `json:"manager"`
	Firewall *string `json:"firewall"` // who a firewall lets reach it, when it restricts a public bind
}

func (AgentService) TableName() string { return "scanner_guard_agent_services" }

// IsExposed reports a service on every address, off the web ports, not sshd and not firewalled.
func (s AgentService) IsExposed() bool {
	return s.Bind != nil && (*s.Bind == "0.0.0.0" || *s.Bind == "::") && s.Port != nil &&
		*s.Port != 80 && *s.Port != 443 && s.Name != "sshd" && (s.Firewall == nil || *s.Firewall == "")
}

// AgentSystem is a site (vhost) or worker of a server.
type AgentSystem struct {
	ID      int64              `json:"id"`
	AgentID int64              `json:"agent_id"`
	Domain  *string            `json:"domain"`
	Root    *string            `json:"root"`
	Stack   *string            `json:"stack"`
	Aliases *db.JSON[[]string] `json:"aliases"` // nil: an agent that doesn't send them
}

func (AgentSystem) TableName() string { return "scanner_guard_agent_systems" }

// AgentContainer is a Docker container of a server.
type AgentContainer struct {
	ID      int64   `json:"id"`
	AgentID int64   `json:"agent_id"`
	Name    string  `json:"name"`
	Image   *string `json:"image"`
	Version *string `json:"version"`
	State   *string `json:"state"`
	Status  *string `json:"status"`
	Ports   *string `json:"ports"`
	Project *string `json:"project"`
}

func (AgentContainer) TableName() string { return "scanner_guard_agent_containers" }

// AgentDependency is a connection of a server; TargetAgentID is the server owning ToIP.
type AgentDependency struct {
	ID            int64   `json:"id"`
	AgentID       int64   `json:"agent_id"`
	From          string  `json:"from"`
	ToIP          string  `json:"to_ip" db:"to_ip"`
	ToPort        int     `json:"to_port"`
	Kind          *string `json:"kind"`
	DetectedBy    *string `json:"detected_by"`
	TargetAgentID *int64  `json:"target_agent_id"`
}

func (AgentDependency) TableName() string { return "scanner_guard_agent_dependencies" }

// AgentFinding is a current finding of a server.
type AgentFinding struct {
	ID          int64     `json:"id"`
	AgentID     int64     `json:"agent_id"`
	Key         string    `json:"key"`
	Severity    string    `json:"severity"`
	Title       string    `json:"title"`
	Evidence    *string   `json:"evidence"`
	FirstSeenAt time.Time `json:"first_seen_at"`
}

func (AgentFinding) TableName() string { return "scanner_guard_agent_findings" }

// AgentFindingHistory is when a finding of a server showed up and went away.
type AgentFindingHistory struct {
	ID       int64      `json:"id"`
	AgentID  int64      `json:"agent_id"`
	Key      string     `json:"key"`
	Severity string     `json:"severity"`
	Title    string     `json:"title"`
	OpenedAt time.Time  `json:"opened_at"`
	ClosedAt *time.Time `json:"closed_at"`
}

func (AgentFindingHistory) TableName() string { return "scanner_guard_agent_finding_history" }

// AgentFindingOpened is dispatched for a finding a server didn't have.
type AgentFindingOpened struct {
	Agent   Agent
	Finding AgentFindingHistory
}

// FindingMute hides findings matching Pattern (a finding id, * wildcards) on Source ("*" = all).
type FindingMute struct {
	ID        int64      `json:"id"`
	Source    string     `json:"source"`
	Pattern   string     `json:"pattern"`
	Reason    *string    `json:"reason"`
	MutedBy   *string    `json:"muted_by"`
	ExpiresAt *time.Time `json:"expires_at"` // nil: until removed
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

func (FindingMute) TableName() string { return "scanner_guard_finding_mutes" }

// AgentInventoryChange is when a service, site, alias or container showed up, changed or went.
type AgentInventoryChange struct {
	ID        int64     `json:"id"`
	AgentID   int64     `json:"agent_id"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	OldValue  *string   `json:"old_value"` // nil: it wasn't there
	NewValue  *string   `json:"new_value"` // nil: it's gone
	ChangedAt time.Time `json:"changed_at"`
}

func (AgentInventoryChange) TableName() string { return "scanner_guard_agent_inventory_changes" }

// IsInventoryStale reports a server whose last snapshot is older than StaleAfterIntervals times
// its interval.
func (g *ScannerGuard) IsInventoryStale(a Agent) bool {
	if a.SnapshotAt == nil {
		return false
	}
	interval := g.config.DefaultSnapshotInterval
	if a.SnapshotInterval != nil && *a.SnapshotInterval > 0 {
		interval = time.Duration(*a.SnapshotInterval) * time.Second
	}
	return a.SnapshotAt.Before(time.Now().Add(-interval * time.Duration(max(g.config.StaleAfterIntervals, 1))))
}

// AgentPublicIPs are every public IP a server answers on: its PublicIPs (set in the panel),
// else Config.PublicIPs, else the one stored from its requests.
func (g *ScannerGuard) AgentPublicIPs(a Agent) []string {
	var set []string
	if a.PublicIPs != nil {
		for _, ip := range a.PublicIPs.V {
			if validIP(strings.TrimSpace(ip)) {
				set = append(set, CanonicalIP(ip))
			}
		}
	}
	if len(set) > 0 {
		return slices.Compact(set)
	}
	if ip, ok := g.config.PublicIPs[a.Source]; ok {
		if validIP(ip) {
			return []string{CanonicalIP(ip)}
		}
		return []string{}
	}
	if a.PublicIP != nil {
		return []string{*a.PublicIP}
	}
	return []string{}
}

// SnapshotError is a snapshot refused for its content (422).
type SnapshotError string

func (e SnapshotError) Error() string { return string(e) }

// RecordSnapshot stores a validated snapshot for its source and queues its normalizing. A
// snapshot older than the newest one received fails.
func (g *ScannerGuard) RecordSnapshot(ctx context.Context, s Snapshot, ip string) (AgentSnapshot, error) {
	collected, ok := parseTime(s.CollectedAt)
	if !ok {
		return AgentSnapshot{}, SnapshotError("collected_at is not a date")
	}
	collected = collected.UTC().Truncate(time.Second)
	if collected.After(time.Now().Add(g.config.Tolerance)) {
		return AgentSnapshot{}, SnapshotError("collected_at is ahead of this clock")
	}
	var snapshot AgentSnapshot
	var agent Agent
	err := db.Transaction(ctx, func(ctx context.Context) error {
		var err error
		agent, _, err = model.FirstOrCreate[Agent](ctx, db.Values{"source": s.Source}, db.Values{"last_seen_at": time.Now().UTC()})
		if err != nil {
			return err
		}
		if agent.SnapshotAt != nil && collected.Before(*agent.SnapshotAt) {
			return SnapshotError("a newer snapshot of this server was already received")
		}
		values := db.Values{"snapshot_at": collected, "last_seen_at": time.Now().UTC()}
		if s.Interval != nil {
			values["snapshot_interval"] = *s.Interval
		}
		if err := model.Update(ctx, &agent, values); err != nil {
			return err
		}
		snapshot, _, err = model.UpdateOrCreate[AgentSnapshot](ctx, db.Values{"agent_id": agent.ID, "collected_at": collected},
			db.Values{"schema": s.Schema, "payload": db.NewJSON(s)})
		return err
	})
	if err != nil {
		return snapshot, err
	}
	if err := g.RecordAgentPublicIP(ctx, &agent, ip); err != nil {
		return snapshot, err
	}
	_, err = queue.Dispatch(ctx, NormalizeSnapshot{SnapshotID: snapshot.ID})
	return snapshot, err
}

// NormalizeSnapshot turns a snapshot into its server's inventory, replacing the whole state; an
// older snapshot than the inventory's is skipped. Then every dependency of the fleet is resolved
// again to the server owning its IP.
type NormalizeSnapshot struct {
	SnapshotID int64
}

func (NormalizeSnapshot) JobName() string { return "scanner-guard:normalize-snapshot" }

func (j NormalizeSnapshot) Handle(ctx context.Context) error {
	return From(ctx).Normalize(ctx, j.SnapshotID)
}

// Normalize is the work of NormalizeSnapshot, run in place.
func (g *ScannerGuard) Normalize(ctx context.Context, snapshotID int64) error {
	snapshot, err := model.Find[AgentSnapshot](ctx, snapshotID)
	if db.IsNotFound(err) {
		return nil // pruned before the job ran
	}
	if err != nil {
		return err
	}
	var agent Agent
	var opened []AgentFindingHistory
	skipped := false
	err = db.Transaction(ctx, func(ctx context.Context) error {
		agent, err = model.Find[Agent](ctx, snapshot.AgentID)
		if db.IsNotFound(err) || (err == nil && agent.InventoryAt != nil && snapshot.CollectedAt.Before(*agent.InventoryAt)) {
			skipped = true
			return nil
		}
		if err != nil {
			return err
		}
		opened, err = g.replace(ctx, &agent, snapshot)
		return err
	})
	if err != nil || skipped {
		return err
	}
	for _, f := range opened {
		if err := event.Dispatch(ctx, AgentFindingOpened{Agent: agent, Finding: f}); err != nil {
			return err
		}
		g.alertFinding(ctx, agent, f)
	}
	// ponytail: one resolution at a time under a cache lock; a lost race is fixed by the next snapshot.
	_, err = g.Cache(ctx).Lock(prefix+":resolve-targets", 2*time.Minute).Run(ctx, g.ResolveTargets)
	return err
}

func opt(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (g *ScannerGuard) replace(ctx context.Context, agent *Agent, snapshot AgentSnapshot) ([]AgentFindingHistory, error) {
	data := snapshot.Payload.V
	id := agent.ID
	hadInventory, previousAt := agent.InventoryAt != nil, agent.InventoryAt
	values := db.Values{"hostname": data.Host.Hostname, "role": opt(data.Host.Role), "cpu_cores": data.Host.CPUCores,
		"mem_gb": data.Host.MemGB, "metrics": nil, "inventory_at": snapshot.CollectedAt}
	if data.Host.OS != "" {
		values["os"] = data.Host.OS
	}
	if data.Metrics != nil {
		values["metrics"] = db.NewJSON(data.Metrics)
	}
	if err := model.Update(ctx, agent, values); err != nil {
		return nil, err
	}

	var ips []db.Values
	seen := map[string]bool{}
	for _, ip := range data.Host.IPs {
		if ip = CanonicalIP(ip); !seen[ip] {
			seen[ip] = true
			ips = append(ips, db.Values{"ip": ip})
		}
	}
	if err := put(ctx, "scanner_guard_agent_ips", id, ips); err != nil {
		return nil, err
	}

	if hadInventory {
		compareContainers := false
		if data.Containers != nil {
			prev, err := model.Query[AgentSnapshot]().WhereEq("agent_id", id).WhereEq("collected_at", previousAt).First(ctx)
			compareContainers = err == nil && prev.Payload.V.Containers != nil
		}
		var containers *[]SnapshotContainer
		if compareContainers {
			containers = data.Containers
		}
		if err := recordChanges(ctx, id, data, snapshot.CollectedAt, containers); err != nil {
			return nil, err
		}
	}

	rows := make([]db.Values, len(data.Services))
	for i, s := range data.Services {
		var bind *string
		if s.Bind != "" {
			b := CanonicalIP(s.Bind)
			bind = &b
		}
		rows[i] = db.Values{"name": s.Name, "protocol": cmp.Or(s.Protocol, "tcp"), "port": s.Port, "bind": bind,
			"version": opt(s.Version), "manager": opt(s.Manager), "firewall": opt(s.Firewall)}
	}
	if err := put(ctx, "scanner_guard_agent_services", id, rows); err != nil {
		return nil, err
	}
	rows = make([]db.Values, len(data.Systems))
	for i, s := range data.Systems {
		var aliases any
		if s.Aliases != nil {
			aliases = db.NewJSON(nonNil(*s.Aliases))
		}
		rows[i] = db.Values{"domain": opt(s.Domain), "root": opt(s.Root), "stack": opt(s.Stack), "aliases": aliases}
	}
	if err := put(ctx, "scanner_guard_agent_systems", id, rows); err != nil {
		return nil, err
	}
	if data.Containers != nil {
		rows = make([]db.Values, len(*data.Containers))
		for i, c := range *data.Containers {
			rows[i] = db.Values{"name": c.Name, "image": opt(c.Image), "version": opt(c.Version), "state": opt(c.State),
				"status": opt(c.Status), "ports": opt(c.Ports), "project": opt(c.Project)}
		}
		if err := put(ctx, "scanner_guard_agent_containers", id, rows); err != nil {
			return nil, err
		}
	}
	rows = make([]db.Values, len(data.Dependencies))
	for i, d := range data.Dependencies {
		rows[i] = db.Values{"from": d.From, "to_ip": CanonicalIP(d.ToIP), "to_port": d.ToPort, "kind": opt(d.Kind),
			"detected_by": opt(d.DetectedBy), "target_agent_id": nil}
	}
	if err := put(ctx, "scanner_guard_agent_dependencies", id, rows); err != nil {
		return nil, err
	}

	existing, err := model.Query[AgentFinding]().WhereEq("agent_id", id).Get(ctx)
	if err != nil {
		return nil, err
	}
	firstSeen := map[string]time.Time{}
	for _, f := range existing {
		firstSeen[f.Key] = f.FirstSeenAt
	}
	ignored, err := g.mutedPatterns(ctx, agent.Source)
	if err != nil {
		return nil, err
	}
	var findings []SnapshotFinding
	for _, f := range data.Findings {
		if !slices.ContainsFunc(ignored, func(p string) bool { return fnmatchCase(p, f.ID) }) {
			findings = append(findings, f)
		}
	}
	opened, err := recordHistory(ctx, id, findings, snapshot.CollectedAt)
	if err != nil {
		return nil, err
	}
	rows = make([]db.Values, len(findings))
	for i, f := range findings {
		first := snapshot.CollectedAt
		if at, ok := firstSeen[f.ID]; ok && at.Before(first) {
			first = at
		}
		rows[i] = db.Values{"key": f.ID, "severity": f.Severity, "title": clip(f.Title, 255), "evidence": opt(f.Evidence), "first_seen_at": first}
	}
	return opened, put(ctx, "scanner_guard_agent_findings", id, rows)
}

// fnmatchCase matches * wildcards, case-sensitively (finding ids hold paths).
func fnmatchCase(pattern, s string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(s, part)
		if i < 0 {
			return false
		}
		s = s[i+len(part):]
	}
	return strings.HasSuffix(s, parts[len(parts)-1])
}

func (g *ScannerGuard) mutedPatterns(ctx context.Context, source string) ([]string, error) {
	patterns := slices.Concat(g.config.IgnoreFindings["*"], g.config.IgnoreFindings[source])
	now := time.Now().UTC()
	mutes, err := model.Query[FindingMute]().WhereIn("source", []string{"*", source}).
		WhereGroup(func(q *model.Builder[FindingMute]) *model.Builder[FindingMute] {
			return q.WhereNull("expires_at").OrWhereGt("expires_at", now)
		}).Get(ctx)
	for _, m := range mutes {
		patterns = append(patterns, m.Pattern)
	}
	return patterns, err
}

func put(ctx context.Context, table string, agentID int64, rows []db.Values) error {
	if _, err := db.Table(table).WhereEq("agent_id", agentID).Delete(ctx); err != nil {
		return err
	}
	for chunk := range slices.Chunk(rows, 500) {
		for _, row := range chunk {
			row["agent_id"] = agentID
		}
		if err := db.Table(table).Insert(ctx, chunk...); err != nil {
			return err
		}
	}
	return nil
}

func recordHistory(ctx context.Context, agentID int64, findings []SnapshotFinding, at time.Time) ([]AgentFindingHistory, error) {
	known, err := model.Query[AgentFindingHistory]().WhereEq("agent_id", agentID).Exists(ctx)
	if err != nil {
		return nil, err
	}
	open, err := model.Query[AgentFindingHistory]().WhereEq("agent_id", agentID).WhereNull("closed_at").Get(ctx)
	if err != nil {
		return nil, err
	}
	openKeys := map[string]bool{}
	for _, h := range open {
		openKeys[h.Key] = true
	}
	current := map[string]bool{}
	var opened []AgentFindingHistory
	for _, f := range findings {
		current[f.ID] = true
		if openKeys[f.ID] {
			continue
		}
		row := AgentFindingHistory{AgentID: agentID, Key: f.ID, Severity: f.Severity, Title: clip(f.Title, 250), OpenedAt: at}
		if err := model.Create(ctx, &row); err != nil {
			return nil, err
		}
		if known {
			opened = append(opened, row)
		}
	}
	var gone []string
	for key := range openKeys {
		if !current[key] {
			gone = append(gone, key)
		}
	}
	if len(gone) > 0 {
		_, err = model.Query[AgentFindingHistory]().WhereEq("agent_id", agentID).WhereNull("closed_at").WhereIn("key", gone).
			Update(ctx, db.Values{"closed_at": at})
	}
	return opened, err
}

// valuesByName is each name's distinct values, sorted and joined; "" when it reports none.
func valuesByName(pairs [][2]string) map[string]string {
	values := map[string][]string{}
	for _, p := range pairs {
		if p[0] == "" {
			continue
		}
		name := clip(p[0], 255)
		if _, ok := values[name]; !ok {
			values[name] = []string{}
		}
		if p[1] != "" && !slices.Contains(values[name], p[1]) {
			values[name] = append(values[name], p[1])
		}
	}
	out := map[string]string{}
	for name, list := range values {
		slices.Sort(list)
		out[name] = clip(strings.Join(list, ", "), 255)
	}
	return out
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func recordChanges(ctx context.Context, agentID int64, data Snapshot, at time.Time, containers *[]SnapshotContainer) error {
	services, err := model.Query[AgentService]().WhereEq("agent_id", agentID).Get(ctx)
	if err != nil {
		return err
	}
	sites, err := model.Query[AgentSystem]().WhereEq("agent_id", agentID).Get(ctx)
	if err != nil {
		return err
	}
	var before, after [][2]string
	for _, s := range services {
		before = append(before, [2]string{s.Name, deref(s.Version)})
	}
	for _, s := range data.Services {
		after = append(after, [2]string{s.Name, s.Version})
	}
	compare := map[string][2]map[string]string{ChangeService: {valuesByName(before), valuesByName(after)}}

	before, after = nil, nil
	for _, s := range sites {
		before = append(before, [2]string{deref(s.Domain), deref(s.Stack)})
	}
	for _, s := range data.Systems {
		after = append(after, [2]string{s.Domain, s.Stack})
	}
	compare[ChangeSite] = [2]map[string]string{valuesByName(before), valuesByName(after)}

	// Aliases only between two snapshots that both carry them.
	if slices.ContainsFunc(sites, func(s AgentSystem) bool { return deref(s.Domain) != "" && s.Aliases != nil }) &&
		slices.ContainsFunc(data.Systems, func(s SnapshotSystem) bool { return s.Domain != "" && s.Aliases != nil }) {
		before, after = nil, nil
		for _, s := range sites {
			if s.Aliases != nil && deref(s.Domain) != "" {
				for _, a := range s.Aliases.V {
					before = append(before, [2]string{a, *s.Domain})
				}
			}
		}
		for _, s := range data.Systems {
			if s.Aliases != nil && s.Domain != "" {
				for _, a := range *s.Aliases {
					after = append(after, [2]string{a, s.Domain})
				}
			}
		}
		compare[ChangeAlias] = [2]map[string]string{valuesByName(before), valuesByName(after)}
	}
	if containers != nil {
		rows, err := model.Query[AgentContainer]().WhereEq("agent_id", agentID).Get(ctx)
		if err != nil {
			return err
		}
		before, after = nil, nil
		for _, c := range rows {
			before = append(before, [2]string{c.Name, strings.TrimSpace(deref(c.Image) + " " + deref(c.Version))})
		}
		for _, c := range *containers {
			after = append(after, [2]string{c.Name, strings.TrimSpace(c.Image + " " + c.Version)})
		}
		compare[ChangeContainer] = [2]map[string]string{valuesByName(before), valuesByName(after)}
	}
	var changes []db.Values
	for _, kind := range slices.Sorted(maps.Keys(compare)) {
		b, a := compare[kind][0], compare[kind][1]
		names := slices.Sorted(maps.Keys(b))
		for name := range a {
			if _, ok := b[name]; !ok {
				names = append(names, name)
			}
		}
		for _, name := range names {
			from, hadFrom := b[name]
			to, hasTo := a[name]
			if hadFrom == hasTo && from == to {
				continue
			}
			row := db.Values{"agent_id": agentID, "kind": kind, "name": name, "old_value": nil, "new_value": nil, "changed_at": at}
			if hadFrom {
				row["old_value"] = from
			}
			if hasTo {
				row["new_value"] = to
			}
			changes = append(changes, row)
		}
	}
	for chunk := range slices.Chunk(changes, 500) {
		if err := db.Table("scanner_guard_agent_inventory_changes").Insert(ctx, chunk...); err != nil {
			return err
		}
	}
	return nil
}

// alertFinding posts a new severe finding to Config.FindingsWebhook ({"content", "text"}, what
// Discord and Slack read). A failure is logged, never raised.
func (g *ScannerGuard) alertFinding(ctx context.Context, agent Agent, f AgentFindingHistory) {
	url := g.config.FindingsWebhook
	if url == "" || !slices.Contains(g.config.FindingAlertSeverities, f.Severity) {
		return
	}
	server := agent.Source
	if agent.Hostname != nil && *agent.Hostname != agent.Source {
		server += " (" + *agent.Hostname + ")"
	}
	text := clip(fmt.Sprintf("%s · %s: %s [%s]", strings.ToUpper(f.Severity), server, f.Title, f.Key), 1900)
	res, err := httpclient.AcceptJSON().Timeout(5*time.Second).JSON(map[string]string{"content": text, "text": text}).Post(ctx, url)
	if err == nil && res.Failed() {
		err = fmt.Errorf("webhook answered %d", res.Status)
	}
	if err != nil {
		slog.WarnContext(ctx, "scanner-guard: finding alert failed", "error", err)
	}
}

// ResolveTargets points every dependency of the fleet at the server owning its IP: loopback is
// the server itself, an IP one server reports is that server, one several report is the
// dependency's own server when it is one of them, unknown (nil, external) otherwise.
func (g *ScannerGuard) ResolveTargets(ctx context.Context) error {
	owners := map[string][]int64{}
	ips, err := model.Query[AgentIP]().Get(ctx)
	if err != nil {
		return err
	}
	for _, row := range ips {
		owners[row.IP] = append(owners[row.IP], row.AgentID)
	}
	agents, err := model.Query[Agent]().Get(ctx)
	if err != nil {
		return err
	}
	for _, a := range agents {
		for _, ip := range g.AgentPublicIPs(a) {
			owners[ip] = append(owners[ip], a.ID)
		}
	}
	targets, err := db.Table("scanner_guard_agent_dependencies").Distinct().Pluck[string](ctx, "to_ip")
	if err != nil {
		return err
	}
	return db.Transaction(ctx, func(ctx context.Context) error {
		for _, ip := range targets {
			q := func() *db.Query { return db.Table("scanner_guard_agent_dependencies").WhereEq("to_ip", ip) }
			if addr, err := netip.ParseAddr(ip); err == nil && addr.IsLoopback() {
				if _, err := q().Update(ctx, db.Values{"target_agent_id": db.Raw("agent_id")}); err != nil {
					return err
				}
				continue
			}
			ids := slices.Compact(slices.Sorted(slices.Values(owners[ip])))
			if len(ids) == 1 {
				if _, err := q().Update(ctx, db.Values{"target_agent_id": ids[0]}); err != nil {
					return err
				}
				continue
			}
			if len(ids) == 0 {
				if _, err := q().Update(ctx, db.Values{"target_agent_id": nil}); err != nil {
					return err
				}
				continue
			}
			if _, err := q().WhereNotIn("agent_id", ids).Update(ctx, db.Values{"target_agent_id": nil}); err != nil {
				return err
			}
			if _, err := q().WhereIn("agent_id", ids).Update(ctx, db.Values{"target_agent_id": db.Raw("agent_id")}); err != nil {
				return err
			}
		}
		return nil
	})
}

// PruneSnapshots deletes raw snapshots older than SnapshotRetentionDays, keeping each server's
// newest (its inventory comes from it).
func (g *ScannerGuard) PruneSnapshots(ctx context.Context) (int64, error) {
	days := g.config.SnapshotRetentionDays
	if days <= 0 {
		return 0, nil
	}
	latest := db.Table("scanner_guard_agent_snapshots").SelectRaw("max(id)").GroupBy("agent_id")
	return model.Query[AgentSnapshot]().Where("created_at", "<", time.Now().UTC().AddDate(0, 0, -days)).
		WhereNotIn("id", latest).Delete(ctx)
}
