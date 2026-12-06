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
	IP                *crypt.Encrypted[string] `json:"-" db:"ip"`
	Path              *crypt.Encrypted[string] `json:"-" db:"path"`
	Host              *string                  `json:"host"`
	Reputation        *string                  `json:"reputation"` // malicious, suspicious or clean
	ReputationDetails *db.JSON[map[string]any] `json:"reputation_details"`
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

// Migrations creates the three tables; Register adds it.
var Migrations = []db.Migration{{Name: "2026_12_05_100000_create_scanner_guard_tables", Run: createTables}}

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
