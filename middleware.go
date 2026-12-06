package scannerguard

import (
	"net/http"
	"net/netip"
	"strings"

	"go.laravel.com/web"

	vf "github.com/jeffersongoncalves/laravel-go-visitor-fingerprint"
)

// BlockScannerRequests rejects blocked and banned IPs and bans scanners, in this order: ignore
// list, IP blocklist, active ban, user agent, ASN, scanner path, then 404 floods after the app.
type BlockScannerRequests struct{}

func (BlockScannerRequests) Handle(r *web.Request, next web.Next) *web.Response {
	g := From(r)
	cfg := g.config
	if !cfg.Enabled {
		return next(r)
	}
	addr, err := netip.ParseAddr(r.IP())
	if err != nil {
		return next(r)
	}
	addr = addr.Unmap()
	if ignored, err := g.IsIPIgnored(r, addr); err != nil {
		return web.Fail(err)
	} else if ignored {
		return next(r)
	}
	reject := &web.Response{Status: cfg.ResponseStatus, Header: http.Header{}}
	if blocked, err := g.IsIPBlocked(r, addr); err != nil {
		return web.Fail(err)
	} else if blocked {
		return reject
	}
	ip := addr.String()
	hash := g.HashIP(r, ip)
	if banned, err := g.IsBanned(r, hash); err != nil {
		return web.Fail(err)
	} else if banned {
		return reject
	}

	path := strings.TrimLeft(r.URL.Path, "/")
	ban := func(reason, matched string, hits int64) error {
		_, err := g.Ban(r, BanRequest{IP: ip, Reason: reason, MatchedValue: matched, HitCount: hits, Path: path, Host: r.Hostname()})
		return err
	}

	pattern, err := g.MatchUserAgent(r, r.Header.Get("User-Agent"))
	if err != nil {
		return web.Fail(err)
	}
	if pattern != "" {
		if cfg.UserAgentBlocklist.Ban {
			if err := ban(ReasonUserAgent, pattern, 1); err != nil {
				return web.Fail(err)
			}
		}
		return reject
	}

	if len(cfg.ASNBlocklist) > 0 {
		if asn := vf.From(r).GeoLocate(r, ip, r.Header).ASN; g.IsASNBlocked(asn) {
			if err := ban(ReasonASN, asn, 1); err != nil {
				return web.Fail(err)
			}
			return reject
		}
	}

	if pattern := g.MatchScannerPath(path); pattern != "" {
		hits, err := g.hit(r, "hits", hash, cfg.BanWindow)
		if err != nil {
			return web.Fail(err)
		}
		if hits >= cfg.BanThreshold {
			if err := ban(ReasonScannerPath, pattern, hits); err != nil {
				return web.Fail(err)
			}
			return reject
		}
		return next(r)
	}

	res := next(r)
	if cfg.NotFoundThreshold > 0 && res.Status == http.StatusNotFound {
		hits, err := g.hit(r, "not-found", hash, cfg.NotFoundWindow)
		if err != nil {
			return web.Fail(err)
		}
		if hits >= cfg.NotFoundThreshold {
			if err := ban(ReasonNotFoundFlood, "404", hits); err != nil {
				return web.Fail(err)
			}
		}
	}
	return res
}
