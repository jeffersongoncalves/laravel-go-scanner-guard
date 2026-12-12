package scannerguard

import (
	"crypto/hmac"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/db"
	"go.laravel.com/model"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

// maxAgentBody caps a signed request body (a diagnosis report is up to 70 KB).
const maxAgentBody = 1 << 20

func (g *ScannerGuard) serverRoutes(route *routing.Router) {
	path := "/" + strings.Trim(g.config.ServerPath, "/")
	route.Post(path, g.forwardedBan).Name("scanner-guard.bans.store")
	route.Get(path, g.denylistHandler).Name("scanner-guard.bans.index")
	route.Post(path+"/heartbeat", g.heartbeat).Name("scanner-guard.agents.heartbeat")
	route.Post(path+"/events", g.agentEvent).Name("scanner-guard.agents.events")
	route.Post(path+"/diagnostics", g.agentDiagnosis).Name("scanner-guard.agents.diagnostics")
	route.Post(path+"/snapshots", g.snapshotHandler).Name("scanner-guard.agents.snapshots")
}

func freshTimestamp(timestamp string, tolerance time.Duration) bool {
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || timestamp == "" || strings.TrimLeft(timestamp, "0123456789") != "" {
		return false
	}
	drift := time.Since(time.Unix(ts, 0))
	return drift.Abs() <= tolerance
}

// verified reads a signed JSON body: 403 unless the timestamp is fresh and the HMAC matches the
// claimed source's secret, 409 for a signature already seen, 422 for a body that doesn't decode.
func (g *ScannerGuard) verified(r *web.Request, dst any) *web.Response {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAgentBody))
	if err != nil {
		return web.Abort(http.StatusBadRequest)
	}
	var claim struct {
		Source any `json:"source"`
	}
	_ = json.Unmarshal(body, &claim)
	source, _ := claim.Source.(string)
	secret := g.SecretFor(source)
	timestamp, signature := r.Header.Get("X-Timestamp"), r.Header.Get("X-Signature")
	if secret == "" || !freshTimestamp(timestamp, g.config.Tolerance) ||
		!hmac.Equal([]byte(Sign(timestamp, string(body), secret)), []byte(signature)) {
		return web.Abort(http.StatusForbidden)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return web.Abortf(http.StatusUnprocessableEntity, "Invalid payload: %v", err)
	}
	added, err := g.Cache(r).Add(r, prefix+":nonce:"+signature, true, 2*g.config.Tolerance)
	if err != nil {
		return web.Fail(err)
	}
	if !added {
		return web.Abort(http.StatusConflict)
	}
	return nil
}

func invalid(format string, args ...any) *web.Response {
	return web.Abortf(http.StatusUnprocessableEntity, format, args...)
}

func validSource(source string) bool { return source != "" && len(source) <= 100 }

func parseTime(value string) (time.Time, bool) {
	for _, layout := range []string{time.RFC3339Nano, time.DateTime, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, value); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

func (g *ScannerGuard) forwardedBan(r *web.Request) *web.Response {
	var in struct {
		IP           string   `json:"ip"`
		Reason       string   `json:"reason"`
		MatchedValue string   `json:"matched_value"`
		HitCount     int64    `json:"hit_count"`
		BannedAt     string   `json:"banned_at"`
		ExpiresAt    string   `json:"expires_at"`
		Offense      *int32   `json:"offense"`
		Source       string   `json:"source"`
		Path         string   `json:"path"`
		Evidence     []string `json:"evidence"`
		Host         string   `json:"host"`
	}
	if res := g.verified(r, &in); res != nil {
		return res
	}
	bannedAt, okBanned := parseTime(in.BannedAt)
	expiresAt, okExpires := parseTime(in.ExpiresAt)
	switch {
	case !validIP(in.IP):
		return invalid("The ip field must be a valid IP address.")
	case in.Reason == "" || len(in.Reason) > 30 || in.MatchedValue == "" || len(in.MatchedValue) > 255:
		return invalid("The reason and matched_value fields are required.")
	case in.HitCount < 1:
		return invalid("The hit_count field must be at least 1.")
	case !okBanned || !okExpires || !expiresAt.After(bannedAt):
		return invalid("The banned_at and expires_at fields must be dates, expires_at after banned_at.")
	case in.Offense != nil && (*in.Offense < 1 || *in.Offense > 65535):
		return invalid("The offense field must be between 1 and 65535.")
	case len(in.Source) > 100 || len(in.Host) > 255 || len(in.Evidence) > 20:
		return invalid("The source, host or evidence field is too long.")
	}
	if _, err := g.RecordForwardedBan(r, ForwardedBan{IP: in.IP, Reason: in.Reason, MatchedValue: in.MatchedValue,
		HitCount: in.HitCount, BannedAt: bannedAt, ExpiresAt: expiresAt, Offense: in.Offense, Source: in.Source,
		Path: in.Path, Host: in.Host, Evidence: in.Evidence}); err != nil {
		return web.Fail(err)
	}
	return web.NoContent().WithStatus(http.StatusCreated)
}

func validIP(ip string) bool {
	_, err := netip.ParseAddr(ip)
	return err == nil
}

// denylistHandler is GET: signed over X-Timestamp + X-Source, read-only, no nonce; the response
// is signed too.
func (g *ScannerGuard) denylistHandler(r *web.Request) *web.Response {
	source, timestamp, signature := r.Header.Get("X-Source"), r.Header.Get("X-Timestamp"), r.Header.Get("X-Signature")
	secret := g.SecretFor(source)
	if secret == "" || !freshTimestamp(timestamp, g.config.Tolerance) ||
		!hmac.Equal([]byte(Sign(timestamp, source, secret)), []byte(signature)) {
		return web.Abort(http.StatusForbidden)
	}
	list, err := g.Denylist(r, source)
	if err != nil {
		return web.Fail(err)
	}
	body, err := json.Marshal(list)
	if err != nil {
		return web.Fail(err)
	}
	now := strconv.FormatInt(time.Now().Unix(), 10)
	res := &web.Response{Status: http.StatusOK, Header: http.Header{}, Body: body}
	res.Header.Set("Content-Type", "application/json")
	res.Header.Set("X-Timestamp", now)
	res.Header.Set("X-Signature", SignResponse(now, signature, source, string(body), secret))
	res.Header.Set("Cache-Control", "no-store, no-transform")
	return res
}

var ruleName = regexp.MustCompile(`^.{1,30}$`)

func (g *ScannerGuard) heartbeat(r *web.Request) *web.Response {
	var in struct {
		Source      string                      `json:"source"`
		Version     *string                     `json:"version"`
		Rules       []string                    `json:"rules"`
		ActiveBans  int64                       `json:"active_bans"`
		StartedAt   *string                     `json:"started_at"`
		Matches     map[string]int64            `json:"matches"`
		OS          *string                     `json:"os"`
		Addresses   []string                    `json:"addresses"`
		UpdateError *string                     `json:"update_error"`
		Hits        map[string]map[string]int64 `json:"hits"`
	}
	if res := g.verified(r, &in); res != nil {
		return res
	}
	if !validSource(in.Source) || len(in.Rules) > 100 || len(in.Addresses) > 32 || len(in.Matches) > 100 || len(in.Hits) > 100 || in.ActiveBans < 0 {
		return invalid("Invalid heartbeat.")
	}
	for _, a := range in.Addresses {
		if !validIP(a) {
			return invalid("The addresses must be IP addresses.")
		}
	}
	matches := map[string]int64{}
	for rule, n := range in.Matches {
		if ruleName.MatchString(rule) && n > 0 {
			matches[rule] = n
		}
	}
	if err := g.RecordAgentMatches(r, in.Source, matches); err != nil {
		return web.Fail(err)
	}
	if _, err := g.RecordFleetHits(r, in.Source, in.Hits); err != nil {
		return web.Fail(err)
	}
	values := db.Values{"version": in.Version, "rules": db.NewJSON(nonNil(in.Rules)), "active_bans": in.ActiveBans,
		"started_at": nil, "last_seen_at": time.Now().UTC(), "update_error": in.UpdateError}
	if in.StartedAt != nil {
		if t, ok := parseTime(*in.StartedAt); ok {
			values["started_at"] = t.UTC()
		}
	}
	if in.OS != nil {
		values["os"] = in.OS
	}
	if in.Addresses != nil {
		values["addresses"] = db.NewJSON(in.Addresses)
	}
	agent, _, err := model.UpdateOrCreate[Agent](r, db.Values{"source": in.Source}, values)
	if err != nil {
		return web.Fail(err)
	}
	if !agent.IsUpdatePending() && agent.UpdateTo != nil {
		if err := model.Update(r, &agent, db.Values{"update_to": nil}); err != nil {
			return web.Fail(err)
		}
	}
	if err := g.RecordAgentPublicIP(r, &agent, r.IP()); err != nil {
		return web.Fail(err)
	}
	return web.NoContent()
}

var fieldName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,31}$`)

func (g *ScannerGuard) agentEvent(r *web.Request) *web.Response {
	var in struct {
		Source  string            `json:"source"`
		Rule    string            `json:"rule"`
		IP      string            `json:"ip"`
		Pattern string            `json:"pattern"`
		Fields  map[string]string `json:"fields"`
		Line    string            `json:"line"`
		Ignored bool              `json:"ignored"`
		At      string            `json:"at"`
	}
	if res := g.verified(r, &in); res != nil {
		return res
	}
	at, okAt := parseTime(in.At)
	if !validSource(in.Source) || in.Rule == "" || len(in.Rule) > 30 || !validIP(in.IP) || !okAt ||
		len(in.Pattern) > 255 || len(in.Line) > 1024 || len(in.Fields) > 20 {
		return invalid("Invalid event.")
	}
	fields := map[string]string{}
	for name, value := range in.Fields {
		if fieldName.MatchString(name) && len(value) <= 255 {
			fields[name] = value
		}
	}
	if _, err := g.RecordAgentEvent(r, in.Source, in.Rule, in.IP, in.Pattern, fields, in.Line, in.Ignored, at); err != nil {
		return web.Fail(err)
	}
	return web.NoContent().WithStatus(http.StatusCreated)
}

func (g *ScannerGuard) agentDiagnosis(r *web.Request) *web.Response {
	var in struct {
		Source string `json:"source"`
		ID     int64  `json:"id"`
		Report string `json:"report"`
	}
	if res := g.verified(r, &in); res != nil {
		return res
	}
	if !validSource(in.Source) || in.ID < 1 || in.Report == "" || len(in.Report) > 70000 {
		return invalid("Invalid diagnosis.")
	}
	ok, err := g.RecordDiagnosis(r, in.Source, in.ID, in.Report)
	if err != nil {
		return web.Fail(err)
	}
	if !ok {
		return web.Abort(http.StatusNotFound)
	}
	return web.NoContent().WithStatus(http.StatusCreated)
}
