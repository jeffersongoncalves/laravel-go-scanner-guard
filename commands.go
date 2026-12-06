package scannerguard

import (
	"context"
	"flag"
	"fmt"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/console"
)

// AggregateAndPruneCommand is scanner-guard:aggregate-and-prune [--rebuild].
type AggregateAndPruneCommand struct{ rebuild bool }

func (*AggregateAndPruneCommand) Name() string { return "scanner-guard:aggregate-and-prune" }
func (*AggregateAndPruneCommand) Description() string {
	return "Fold bans into daily stats, then purge expired and prune old ban rows"
}
func (c *AggregateAndPruneCommand) Flags(flags *flag.FlagSet) {
	flags.BoolVar(&c.rebuild, "rebuild", false, "Recount every day from the ban rows left instead of keeping the higher counters")
}
func (c *AggregateAndPruneCommand) Run(ctx context.Context, out *console.Console) error {
	deleted, err := From(ctx).AggregateAndPrune(ctx, c.rebuild)
	if err != nil {
		return err
	}
	out.Successf("Aggregated. Deleted %d ban row(s).", deleted)
	return nil
}

// SyncDenylistCommand is scanner-guard:sync-denylist.
type SyncDenylistCommand struct{}

func (*SyncDenylistCommand) Name() string { return "scanner-guard:sync-denylist" }
func (*SyncDenylistCommand) Description() string {
	return "Push the denylist (static entries + active bans) to every sink"
}
func (*SyncDenylistCommand) Run(ctx context.Context, out *console.Console) error {
	g := From(ctx)
	failed, err := g.SyncDenylist(ctx)
	if err != nil {
		return err
	}
	if len(failed) > 0 {
		return fmt.Errorf("sink(s) failed: %s", strings.Join(failed, ", "))
	}
	out.Successf("Synced %d sink(s).", len(g.Sinks()))
	return nil
}

// BanCommand is scanner-guard:ban [--duration SECONDS] <ip> (reason manual).
type BanCommand struct{ duration int }

func (*BanCommand) Name() string        { return "scanner-guard:ban" }
func (*BanCommand) Description() string { return "Ban an IP by hand" }
func (c *BanCommand) Flags(flags *flag.FlagSet) {
	flags.IntVar(&c.duration, "duration", 0, "Ban `seconds`; default SCANNER_GUARD_BAN_DURATION")
}
func (*BanCommand) Arguments() []laravel.Argument {
	return []laravel.Argument{{Name: "IP", Description: "The IP address", Required: true}}
}
func (c *BanCommand) Run(ctx context.Context, out *console.Console) error {
	ip := out.Args[0]
	ban, err := From(ctx).Ban(ctx, BanRequest{IP: ip, Reason: ReasonManual, MatchedValue: "cli", Duration: time.Duration(c.duration) * time.Second})
	if err != nil {
		return err
	}
	if ban == nil {
		out.Warnf("%s is ignored or being banned already.", ip)
		return nil
	}
	out.Successf("Banned %s until %s.", ip, ban.ExpiresAt.Format(time.RFC3339))
	return nil
}

// UnbanCommand is scanner-guard:unban <ip>.
type UnbanCommand struct{}

func (*UnbanCommand) Name() string        { return "scanner-guard:unban" }
func (*UnbanCommand) Description() string { return "Lift every active ban of an IP" }
func (*UnbanCommand) Arguments() []laravel.Argument {
	return []laravel.Argument{{Name: "IP", Description: "The IP address", Required: true}}
}
func (*UnbanCommand) Run(ctx context.Context, out *console.Console) error {
	deleted, err := From(ctx).Unban(ctx, out.Args[0])
	if err != nil {
		return err
	}
	out.Successf("Lifted %d ban(s) of %s.", deleted, out.Args[0])
	return nil
}
