package scannerguard

import (
	"context"
	"time"

	"go.laravel.com/crypt"
	"go.laravel.com/date"
	"go.laravel.com/db"
	"go.laravel.com/schema"
)

// Ban is one ban, active until ExpiresAt.
type Ban struct {
	ID           int64     `json:"id"`
	IPHash       string    `json:"ip_hash"` // salted hash of the IP (visitor-fingerprint's HashIP)
	Reason       string    `json:"reason"`
	MatchedValue string    `json:"matched_value"`
	HitCount     int64     `json:"hit_count"`
	BannedAt     time.Time `json:"banned_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Offense      *int32    `json:"offense"` // 1-based offense when escalation is on
	Source       *string   `json:"source"`
	// The IP and the path without its query string, StoreDetails only.
	IP   *crypt.Encrypted[string] `json:"-" db:"ip"`
	Path *crypt.Encrypted[string] `json:"-" db:"path"`
	// The log lines an agent banned on, StoreDetails only.
	Evidence          *crypt.Encrypted[[]string] `json:"-" db:"evidence"`
	Host              *string                    `json:"host"`
	Reputation        *string                    `json:"reputation"` // malicious, suspicious or clean
	ReputationDetails *db.JSON[map[string]any]   `json:"reputation_details"`
}

func (Ban) TableName() string { return "scanner_guard_bans" }

// Counts is label → count.
type Counts = map[string]int64

// BanDailyStat is one day of bans, kept after the ban rows are pruned.
type BanDailyStat struct {
	ID               int64            `json:"id"`
	Date             date.Date        `json:"date"`
	BansCount        int64            `json:"bans_count"`
	HitsTotal        int64            `json:"hits_total"`
	ReasonStats      *db.JSON[Counts] `json:"reason_stats"`
	TopMatchedValues *db.JSON[Counts] `json:"top_matched_values"` // the day's 10 most banned matched values
	CreatedAt        time.Time        `json:"created_at"`
	UpdatedAt        time.Time        `json:"updated_at"`
}

func (BanDailyStat) TableName() string { return "scanner_guard_ban_daily_stats" }

// BlocklistEntry is a runtime block/ignore entry (Kind: KindIP, KindUserAgent, KindIgnore),
// merged with the config lists.
type BlocklistEntry struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Value     string    `json:"value"`
	Note      *string   `json:"note"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (BlocklistEntry) TableName() string { return "scanner_guard_blocklist" }

// Migrations creates the tables; Register adds them.
var Migrations = []db.Migration{
	{Name: "2026_12_05_100000_create_scanner_guard_tables", Run: createTables},
	{Name: "2026_12_12_200000_create_scanner_guard_fleet_tables", Run: createFleetTables},
	{Name: "2026_12_13_100000_create_scanner_guard_inventory_tables", Run: createInventoryTables},
}

func createTables(ctx context.Context) error {
	if err := schema.Create(ctx, "scanner_guard_bans", func(t *schema.Blueprint) {
		t.ID()
		t.String("ip_hash").Length(64).Index()
		t.String("reason").Length(30)
		t.String("matched_value")
		t.BigInteger("hit_count")
		t.Timestamp("banned_at")
		t.Timestamp("expires_at").Index()
		t.Integer("offense").Nullable()
		t.String("source").Length(100).Nullable().Index()
		t.Text("ip").Nullable() // encrypted, StoreDetails only
		t.Text("path").Nullable()
		t.String("host").Nullable().Index()
		t.String("reputation").Length(12).Nullable().Index()
		t.JSON("reputation_details").Nullable()
	}); err != nil {
		return err
	}
	if err := schema.Create(ctx, "scanner_guard_ban_daily_stats", func(t *schema.Blueprint) {
		t.ID()
		t.Date("date").Unique()
		t.BigInteger("bans_count").Default(0)
		t.BigInteger("hits_total").Default(0)
		t.JSON("reason_stats").Nullable()
		t.JSON("top_matched_values").Nullable()
		t.Timestamps()
	}); err != nil {
		return err
	}
	return schema.Create(ctx, "scanner_guard_blocklist", func(t *schema.Blueprint) {
		t.ID()
		t.String("kind").Length(20)
		t.String("value")
		t.String("note").Nullable()
		t.Timestamps()
		t.Unique("kind", "value")
	})
}

func createFleetTables(ctx context.Context) error {
	steps := []func() error{
		func() error {
			return schema.Alter(ctx, "scanner_guard_bans", func(t *schema.Blueprint) { t.Text("evidence").Nullable() })
		},
		func() error {
			return schema.Create(ctx, "scanner_guard_agents", func(t *schema.Blueprint) {
				t.ID()
				t.String("source").Length(100).Unique()
				t.String("group").Length(100).Nullable().Index()
				t.JSON("tags").Nullable()
				t.String("version").Length(50).Nullable()
				t.String("update_to").Length(20).Nullable()
				t.Text("update_error").Nullable()
				t.String("os").Length(100).Nullable()
				t.JSON("addresses").Nullable()
				t.String("public_ip").Length(45).Nullable()
				t.String("egress_ip").Length(45).Nullable()
				t.JSON("rules").Nullable()
				t.BigInteger("active_bans").Default(0)
				t.Timestamp("started_at").Nullable()
				t.Timestamp("last_seen_at").Index()
				t.Timestamps()
			})
		},
		func() error {
			return schema.Create(ctx, "scanner_guard_agent_events", func(t *schema.Blueprint) {
				t.ID()
				t.String("source").Length(100).Index()
				t.String("rule").Length(30)
				t.String("ip_hash").Length(64)
				t.Text("ip").Nullable()
				t.String("pattern").Nullable()
				t.JSON("fields").Nullable()
				t.Text("line").Nullable()
				t.Boolean("ignored").Default(false)
				t.String("fingerprint").Length(64).Index()
				t.Boolean("first_seen").Default(false)
				t.Timestamp("occurred_at").Index()
				t.Timestamps()
			})
		},
		func() error {
			return schema.Create(ctx, "scanner_guard_agent_metrics", func(t *schema.Blueprint) {
				t.ID()
				t.String("source").Length(100)
				t.String("rule").Length(30)
				t.Timestamp("hour").Index()
				t.BigInteger("matches").Default(0)
				t.Unique("source", "rule", "hour")
			})
		},
		func() error {
			return schema.Create(ctx, "scanner_guard_agent_rules", func(t *schema.Blueprint) {
				t.ID()
				t.String("name").Length(30).Unique()
				t.Integer("threshold")
				t.String("window").Length(20)
				t.String("ban")
				t.Timestamps()
			})
		},
		func() error {
			return schema.Create(ctx, "scanner_guard_agent_nginx_rules", func(t *schema.Blueprint) {
				t.ID()
				t.String("name").Length(30).Unique()
				t.Boolean("enabled").Default(false)
				t.JSON("except").Nullable()
				t.Timestamps()
			})
		},
		func() error {
			return schema.Create(ctx, "scanner_guard_diagnosis_requests", func(t *schema.Blueprint) {
				t.ID()
				t.Text("ip")
				t.Integer("capture").Default(0)
				t.String("requested_by").Nullable()
				t.Timestamps()
			})
		},
		func() error {
			return schema.Create(ctx, "scanner_guard_agent_diagnostics", func(t *schema.Blueprint) {
				t.ID()
				t.BigInteger("request_id").Nullable().Index()
				t.String("source").Length(100).Index()
				t.Text("ip")
				t.Integer("capture").Default(0)
				t.Text("report").Nullable()
				t.Timestamp("sent_at").Nullable()
				t.Timestamp("completed_at").Nullable().Index()
				t.Timestamps()
			})
		},
	}
	for _, step := range steps {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

func createInventoryTables(ctx context.Context) error {
	agent := func(t *schema.Blueprint) {
		t.ForeignID("agent_id").References("scanner_guard_agents").CascadeOnDelete()
	}
	tables := []struct {
		name string
		cols func(t *schema.Blueprint)
	}{
		{"scanner_guard_agent_snapshots", func(t *schema.Blueprint) {
			t.String("schema").Length(50)
			t.DateTime("collected_at")
			t.JSON("payload")
			t.Timestamps()
			t.Unique("agent_id", "collected_at")
			t.Index("created_at")
		}},
		{"scanner_guard_agent_ips", func(t *schema.Blueprint) {
			t.String("ip").Length(45).Index()
			t.Unique("agent_id", "ip")
		}},
		{"scanner_guard_agent_services", func(t *schema.Blueprint) {
			t.String("name").Length(100)
			t.String("protocol").Length(10).Default("tcp")
			t.Integer("port").Nullable()
			t.String("bind").Length(45).Nullable()
			t.String("version").Length(100).Nullable()
			t.String("manager").Length(50).Nullable()
			t.String("firewall").Nullable()
		}},
		{"scanner_guard_agent_systems", func(t *schema.Blueprint) {
			t.String("domain").Nullable()
			t.String("root").Length(500).Nullable()
			t.String("stack").Length(100).Nullable()
			t.JSON("aliases").Nullable()
		}},
		{"scanner_guard_agent_containers", func(t *schema.Blueprint) {
			t.String("name")
			t.String("image").Nullable()
			t.String("version").Length(100).Nullable()
			t.String("state").Length(30).Nullable()
			t.String("status").Length(100).Nullable()
			t.String("ports").Length(500).Nullable()
			t.String("project").Length(100).Nullable()
		}},
		{"scanner_guard_agent_dependencies", func(t *schema.Blueprint) {
			t.String("from")
			t.String("to_ip").Length(45).Index()
			t.Integer("to_port")
			t.String("kind").Length(50).Nullable()
			t.String("detected_by").Length(20).Nullable()
			t.ForeignID("target_agent_id").Nullable().References("scanner_guard_agents").NullOnDelete()
		}},
		{"scanner_guard_agent_findings", func(t *schema.Blueprint) {
			t.String("key").Length(150) // ponytail: MySQL default collation folds case; use utf8mb4_bin there if ids differ only by case
			t.String("severity").Length(10).Index()
			t.String("title")
			t.Text("evidence").Nullable()
			t.DateTime("first_seen_at")
			t.Unique("agent_id", "key")
		}},
		{"scanner_guard_agent_finding_history", func(t *schema.Blueprint) {
			t.String("key")
			t.String("severity").Length(10)
			t.String("title")
			t.Timestamp("opened_at")
			t.Timestamp("closed_at").Nullable().Index()
			t.Index("agent_id", "closed_at")
		}},
		{"scanner_guard_agent_inventory_changes", func(t *schema.Blueprint) {
			t.String("kind").Length(10)
			t.String("name")
			t.String("old_value").Nullable()
			t.String("new_value").Nullable()
			t.DateTime("changed_at")
			t.Index("agent_id", "changed_at")
			t.Index("kind", "name")
		}},
	}
	if err := schema.Alter(ctx, "scanner_guard_agents", func(t *schema.Blueprint) {
		t.String("hostname").Nullable()
		t.String("role").Length(30).Nullable()
		t.Integer("cpu_cores").Nullable()
		t.Decimal("mem_gb", 10, 2).Nullable()
		t.JSON("metrics").Nullable()
		t.Integer("snapshot_interval").Nullable()
		t.DateTime("snapshot_at").Nullable()
		t.DateTime("inventory_at").Nullable()
		t.JSON("public_ips").Nullable()
	}); err != nil {
		return err
	}
	for _, table := range tables {
		if err := schema.Create(ctx, table.name, func(t *schema.Blueprint) {
			t.ID()
			agent(t)
			table.cols(t)
		}); err != nil {
			return err
		}
	}
	return schema.Create(ctx, "scanner_guard_finding_mutes", func(t *schema.Blueprint) {
		t.ID()
		t.String("source").Default("*")
		t.String("pattern")
		t.Text("reason").Nullable()
		t.String("muted_by").Nullable()
		t.Timestamp("expires_at").Nullable()
		t.Timestamps()
		t.Index("source", "expires_at")
	})
}
