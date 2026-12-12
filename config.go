package scannerguard

import (
	"time"

	ipr "github.com/jeffersongoncalves/laravel-go-ip-reputation"
)

// Ban reasons.
const (
	ReasonScannerPath   = "scanner_path"
	ReasonASN           = "asn_blocklist"
	ReasonNotFoundFlood = "not_found_flood"
	ReasonUserAgent     = "user_agent"
	ReasonManual        = "manual"
)

// Blocklist entry kinds.
const (
	KindIP        = "ip"
	KindUserAgent = "user_agent"
	KindIgnore    = "ignore"
)

// UserAgentBlocklist decides what blocked user agents get.
type UserAgentBlocklist struct {
	BlockEmpty bool     // SCANNER_GUARD_BLOCK_EMPTY_USER_AGENT, default false
	Patterns   []string // fnmatch-style, case-insensitive, against the whole user agent
	Ban        bool     // SCANNER_GUARD_USER_AGENT_ACTION: ban (true, default) or reject
}

// ReputationConfig checks new bans with laravel-go-ip-reputation (install its package).
type ReputationConfig struct {
	Provider ipr.Provider // SCANNER_GUARD_REPUTATION_DRIVER; "" = ip-reputation's default
	Check    bool         // SCANNER_GUARD_REPUTATION_CHECK: keep each new ban's verdict on its row
	Report   bool         // SCANNER_GUARD_REPUTATION_REPORT: report bans to AbuseIPDB
	// Ban reason → AbuseIPDB categories. A reason not listed isn't reported.
	Categories map[string][]int
}

// Config holds the package settings. Env vars cover the switches; set the lists in code.
type Config struct {
	Enabled      bool     // SCANNER_GUARD_ENABLED, default true
	Middleware   bool     // append BlockScannerRequests to the global middleware, default true
	StoreDetails bool     // SCANNER_GUARD_STORE_DETAILS: keep IP and path on each ban, encrypted
	ScannerPaths []string // fnmatch-style, case-insensitive, against the path without its leading slash
	// SCANNER_GUARD_BAN_THRESHOLD: scanner-path hits within BanWindow that ban. Default 3.
	BanThreshold int64
	BanWindow    time.Duration // SCANNER_GUARD_BAN_WINDOW, seconds, default 300
	BanDuration  time.Duration // SCANNER_GUARD_BAN_DURATION, seconds, default 86400
	// Ban length per offense (the last repeats). Empty = off: every ban lasts BanDuration.
	Escalation             []time.Duration
	EscalationLookbackDays int // SCANNER_GUARD_ESCALATION_LOOKBACK_DAYS, default 365
	EscalationReasons      []string
	// SCANNER_GUARD_NOT_FOUND_THRESHOLD: 404s within NotFoundWindow that ban. 0 = off.
	NotFoundThreshold int64
	NotFoundWindow    time.Duration // SCANNER_GUARD_NOT_FOUND_WINDOW, seconds, default 60
	// ASNs (AS16276) to ban at once. Needs a visitor-fingerprint geo driver that knows the ASN.
	ASNBlocklist []string
	IPBlocklist  []string // IPs and CIDR ranges always rejected; never expire, never written as bans
	// IPs and CIDR ranges never blocked or banned (ranges wider than /8 or /16 are ignored).
	IPIgnore           []string
	UserAgentBlocklist UserAgentBlocklist
	Reputation         ReputationConfig
	Store              string        // SCANNER_GUARD_STORE: cache store; "" = the default store
	NegativeCacheTTL   time.Duration // SCANNER_GUARD_NEGATIVE_CACHE_TTL, seconds, default 60
	ResponseStatus     int           // SCANNER_GUARD_RESPONSE_STATUS, default 404
	SyncOnBan          bool          // SCANNER_GUARD_SYNC_ON_BAN: sync the sinks after each ban. Default true
	RetentionDays      int           // SCANNER_GUARD_RETENTION_DAYS, default 90
	// SCANNER_GUARD_PURGE_EXPIRED_AFTER_DAYS: delete bans expired this long ago. Default 0;
	// -1 (the default with StoreDetails) keeps them until RetentionDays.
	PurgeExpiredAfterDays int
	AutoPrune             bool // SCANNER_GUARD_AUTO_PRUNE: aggregate-and-prune daily. Default true
	// Denylist sinks (separate modules: nginx, apache, caddy...).
	Sinks []DenylistSink

	// Server (SCANNER_GUARD_HTTP_SERVER_ENABLED) adds the routes agents and satellite apps call,
	// under ServerPath (SCANNER_GUARD_HTTP_SERVER_PATH, default scanner-guard/bans): forwarded
	// bans, the denylist pull, heartbeats, events and diagnoses.
	Server     bool
	ServerPath string
	// Secret (SCANNER_GUARD_HTTP_SECRET) signs every request; a source in Secrets must use its
	// own. Tolerance (SCANNER_GUARD_HTTP_TOLERANCE, seconds, default 300) bounds the timestamp.
	Secret    string
	Secrets   map[string]string
	Tolerance time.Duration
	// FleetRules ban an IP once the agents together reach a rule's threshold (agent 2.20.0+
	// heartbeat hits); FleetBan is the ban length per offense (default 1d, 7d, 30d).
	FleetRules map[string]FleetRule
	FleetBan   []time.Duration
	// PublicIPs pins an agent's public IP by source (servers behind one shared NAT).
	PublicIPs map[string]string

	// Inventory (scanner-guard-agent 2.13.0+ snapshots). Raw snapshots are kept
	// SnapshotRetentionDays (SCANNER_GUARD_SNAPSHOT_RETENTION_DAYS, default 7); a server whose
	// last snapshot is older than StaleAfterIntervals times its interval (DefaultSnapshotInterval
	// when it sends none) is stale.
	SnapshotRetentionDays   int
	DefaultSnapshotInterval time.Duration
	StaleAfterIntervals     int
	// IgnoreFindings are finding ids (* wildcards) never stored, by source ("*" = every server);
	// FindingMute rows add to them.
	IgnoreFindings map[string][]string
	// FindingsWebhook (SCANNER_GUARD_FINDINGS_WEBHOOK) gets each new finding of these severities
	// as {"content", "text"}, what Discord and Slack incoming webhooks read.
	FindingsWebhook        string
	FindingAlertSeverities []string
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config {
	return Config{
		Enabled:    true,
		Middleware: true,
		ScannerPaths: []string{
			"wp-admin*", "wp-login*", "wp-json*", "wp-content*", "wp-includes*", "wordpress*",
			"xmlrpc.php", "*.git/config", "*.git/HEAD", ".env*", ".docker/*", ".aws/*",
			".vscode/sftp.json", "config.json", "*phpmyadmin*", "*pma*", "adminer*.php", "phpinfo.php",
			"vendor/phpunit/*", "_ignition/execute-solution", "laravel/.env", "server-status",
			"server-info", "cgi-bin/*", "actuator/*", "owa/auth/logon.jsp", "sitecore/*", "umbraco/*",
			"jenkins/*", "solr/*", "geoserver/*", "ALFA_DATA/*",
		},
		BanThreshold:           3,
		BanWindow:              5 * time.Minute,
		BanDuration:            24 * time.Hour,
		EscalationLookbackDays: 365,
		EscalationReasons:      []string{ReasonScannerPath, ReasonNotFoundFlood, ReasonUserAgent},
		NotFoundWindow:         time.Minute,
		UserAgentBlocklist:     UserAgentBlocklist{Ban: true},
		Reputation: ReputationConfig{Categories: map[string][]int{
			"scanner_path":    {21, 19},
			"not_found_flood": {19, 21},
			"user_agent":      {19},
			"web_attack":      {21},
			"web_login":       {18, 21},
			"bad_request":     {14, 21},
			"ssh_bruteforce":  {18, 22},
		}},
		NegativeCacheTTL:        time.Minute,
		ResponseStatus:          404,
		SyncOnBan:               true,
		RetentionDays:           90,
		AutoPrune:               true,
		ServerPath:              "scanner-guard/bans",
		Tolerance:               5 * time.Minute,
		FleetBan:                []time.Duration{24 * time.Hour, 7 * 24 * time.Hour, 30 * 24 * time.Hour},
		SnapshotRetentionDays:   7,
		DefaultSnapshotInterval: 5 * time.Minute,
		StaleAfterIntervals:     3,
		FindingAlertSeverities:  []string{"critical", "high"},
	}
}
