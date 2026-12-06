package scannerguard

import (
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// fnmatch without flags (* and ?, * crosses /), ASCII case-insensitive.
// ponytail: no [class] support, PHP's fnmatch has it; add if a pattern needs it.
func fnmatch(pattern, value string) bool {
	if pattern == "" {
		return value == ""
	}
	if pattern[0] == '*' {
		for i := 0; i <= len(value); i++ {
			if fnmatch(pattern[1:], value[i:]) {
				return true
			}
		}
		return false
	}
	if value == "" {
		return false
	}
	p, v := pattern[0], value[0]
	return (p == '?' || unicode.ToLower(rune(p)) == unicode.ToLower(rune(v))) && fnmatch(pattern[1:], value[1:])
}

// cidr parses "203.0.113.9" or "203.0.113.0/24" (IPv4 or IPv6, IPv4-mapped unmapped).
func cidr(entry string) (netip.Prefix, bool) {
	entry = strings.TrimSpace(entry)
	if addr, err := netip.ParseAddr(entry); err == nil {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	prefix, err := netip.ParsePrefix(entry)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked(), true
}

// IPInList reports whether ip is in any of entries (IPs or CIDRs; invalid entries never match).
func IPInList(ip netip.Addr, entries []string) bool {
	ip = ip.Unmap()
	for _, entry := range entries {
		if prefix, ok := cidr(entry); ok && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// narrow drops ignore entries wider than /8 (IPv4) or /16 (IPv6).
func narrow(entries []string) []string {
	var out []string
	for _, entry := range entries {
		if prefix, ok := cidr(entry); ok && prefix.Bits() >= map[bool]int{true: 8, false: 16}[prefix.Addr().Is4()] {
			out = append(out, entry)
		}
	}
	return out
}

// asnNumber reads "AS16276 OVH SAS" / "16276" as "16276"; "" when there is none.
func asnNumber(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && strings.EqualFold(value[:2], "as") {
		value = value[2:]
	}
	end := strings.IndexFunc(value, func(c rune) bool { return c < '0' || c > '9' })
	if end >= 0 {
		value = value[:end]
	}
	return value
}

func sanitizeReason(reason string) string {
	return strings.Map(func(c rune) rune {
		if c < 128 && (unicode.IsLetter(c) || unicode.IsDigit(c) || c == '_' || c == '.' || c == '-') {
			return c
		}
		return -1
	}, reason)
}

// cleanPath drops the query string and NULs, at most 2048 characters.
func cleanPath(path string) string {
	path, _, _ = strings.Cut(path, "?")
	return clip(strings.ReplaceAll(path, "\x00", ""), 2048)
}

func clip(value string, limit int) string {
	if r := []rune(value); len(r) > limit {
		return string(r[:limit])
	}
	return value
}

// Comment is "# reason" or "# reason, expires <time>", for config-file sinks.
func Comment(entry DenylistEntry) string {
	if entry.ExpiresAt != nil {
		return "# " + entry.Reason + ", expires " + entry.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return "# " + entry.Reason
}

// SyncFile writes contents to path when it changed (temp file + rename, so a reload never reads
// half a file), then runs reload (a shell command, e.g. "sudo nginx -s reload"). A <path>.reload
// marker stays while the reload hasn't succeeded, so the next sync runs it again even if the file
// is already current. A failing reload is logged, not returned: the file is written.
func SyncFile(path, contents, reload string) error {
	reload = strings.TrimSpace(reload)
	pending := path + ".reload"
	if current, err := os.ReadFile(path); err != nil || string(current) != contents {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if _, err := os.Stat(pending); reload != "" && err != nil {
			if err := os.WriteFile(pending, nil, 0o644); err != nil {
				return err
			}
		}
		temp := path + "." + strconv.Itoa(os.Getpid()) + ".tmp"
		if err := os.WriteFile(temp, []byte(contents), 0o644); err != nil {
			return err
		}
		if err := os.Rename(temp, path); err != nil {
			_ = os.Remove(temp)
			return err
		}
	} else if _, err := os.Stat(pending); err != nil {
		return nil
	}
	if reload == "" {
		return nil
	}
	cmd := exec.Command("sh", "-c", reload)
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/C", reload)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		slog.Error("scanner-guard: reload command failed", "command", reload, "error", err, "output", strings.TrimSpace(string(out)))
		return nil
	}
	_ = os.Remove(pending)
	return nil
}
