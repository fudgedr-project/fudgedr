package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/term"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
	"github.com/fudgedr-project/fudgedr/internal/sign"
)

var terminalInteractive = func() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

var readConfirmation = func() (string, error) {
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return line, nil
}

// requireMutationConfirmation rejects destructive non-dry-run commands that
// lack --yes when no interactive terminal is available to confirm them.
func requireMutationConfirmation(command string, dryRun, yes bool) error {
	if dryRun || yes || terminalInteractive() {
		return nil
	}
	return fmt.Errorf("%w: %s requires --yes in non-interactive mode (or use --dry-run)", config.ErrUsage, command)
}

type mutationDetails struct {
	Components []string
	Map        map[string]string
	LiveDrill  bool
	Notes      []string
}

type mutationSummary struct {
	Command      string
	Env          string
	ConfigPath   string
	Project      string
	RunID        string
	RunTimestamp string
	LiveContext  string
	Hosts        []string
	Components   []string
	Notes        []string
}

func newMutationSummary(command string, globals globalOptions, rt *core.Runtime, runID string, details ...mutationDetails) mutationSummary {
	return buildMutationSummary(command, globals, rt, runID, true, details...)
}

func newMutationSummaryWithoutRunLookup(command string, globals globalOptions, rt *core.Runtime, runID string, details ...mutationDetails) mutationSummary {
	return buildMutationSummary(command, globals, rt, runID, false, details...)
}

func buildMutationSummary(command string, globals globalOptions, rt *core.Runtime, runID string, resolveRun bool, details ...mutationDetails) mutationSummary {
	detail := mutationDetails{}
	if len(details) > 0 {
		detail = details[0]
	}
	summary := mutationSummary{Command: command, Env: globals.EnvName, ConfigPath: globals.ConfigPath}
	if rt == nil {
		return summary
	}
	if rt.EnvName != "" {
		summary.Env = rt.EnvName
	}
	if rt.ConfigPath != "" {
		summary.ConfigPath = rt.ConfigPath
	}
	if rt.Config != nil {
		summary.Project = rt.Config.Project.Name
		summary.Components = effectiveMutationComponents(rt.Config, detail.Components, detail.Map)
		if detail.LiveDrill {
			summary.LiveContext = rt.Config.Drill.LiveContext
			summary.Hosts, summary.Notes = liveDrillHosts(rt, summary.ConfigPath, summary.Notes)
		} else {
			summary.Hosts = rt.Config.HostList()
		}
	}
	if mutationResolvesRun(command) && resolveRun {
		summary.RunID, summary.RunTimestamp, summary.Notes = resolveMutationRun(rt, runID, summary.Notes)
	} else if runID != "" {
		summary.RunID = runID
	}
	summary.Notes = append(summary.Notes, detail.Notes...)
	return summary
}

func resolveMutationRun(rt *core.Runtime, requested string, notes []string) (string, string, []string) {
	if rt == nil || rt.Store == nil {
		notes = append(notes, "run resolution failed: store unavailable")
		return requested, "", notes
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
	if err != nil {
		notes = append(notes, "run resolution failed: "+err.Error())
		return requested, "", notes
	}
	selected, err := s3store.SelectRun(entries, requested)
	if err != nil {
		notes = append(notes, "run resolution failed: "+err.Error())
		return requested, "", notes
	}
	timestamp := selected.Record.StartedAt
	if timestamp == "" {
		timestamp = selected.Record.FinishedAt
	}
	return selected.Record.RunID, timestamp, notes
}

func effectiveMutationComponents(cfg *config.Config, filter []string, mapping map[string]string) []string {
	names := cfg.DriverNames()
	selected := make([]string, 0, len(names))
	if len(filter) == 0 {
		selected = append(selected, names...)
	} else {
		wanted := map[string]bool{}
		for _, name := range filter {
			wanted[name] = true
		}
		for _, name := range names {
			if wanted[name] {
				selected = append(selected, name)
			}
		}
		for _, name := range filter {
			if _, ok := cfg.Drivers[name]; !ok {
				selected = append(selected, name)
			}
		}
	}
	sourceByTarget := map[string]string{}
	for source, target := range mapping {
		sourceByTarget[target] = source
	}
	rendered := make([]string, 0, len(selected))
	for _, name := range selected {
		if source, ok := sourceByTarget[name]; ok && source != name {
			rendered = append(rendered, source+"->"+name)
			continue
		}
		rendered = append(rendered, name)
	}
	return rendered
}

func liveDrillHosts(rt *core.Runtime, configPath string, notes []string) ([]string, []string) {
	if rt.Config.Drill.LiveTarget {
		return rt.Config.HostList(), notes
	}
	if strings.TrimSpace(rt.Config.Drill.LiveContext) == "" {
		return nil, append(notes, "live target resolution failed: live_context is unset")
	}
	_, liveCfg, err := config.FindLiveTargetEnvWithOptions(configPath, rt.Config.Drill.LiveContext, rt.LiveTargetLoadOptions())
	if err != nil {
		return nil, append(notes, "live target resolution failed: "+err.Error())
	}
	if liveCfg == nil || len(liveCfg.HostList()) == 0 {
		return nil, append(notes, "live target resolution failed: no live target hosts configured")
	}
	return liveCfg.HostList(), notes
}

func (s mutationSummary) render() string {
	var builder strings.Builder
	builder.WriteString("fudgectl: confirmation required\n")
	fmt.Fprintf(&builder, "  command: %s\n", s.Command)
	fmt.Fprintf(&builder, "  env: %s\n", s.Env)
	fmt.Fprintf(&builder, "  config: %s\n", s.ConfigPath)
	if s.Project != "" {
		fmt.Fprintf(&builder, "  project: %s\n", s.Project)
	}
	if s.RunID != "" {
		if s.RunTimestamp != "" {
			fmt.Fprintf(&builder, "  run: %s (timestamp: %s)\n", s.RunID, s.RunTimestamp)
		} else {
			fmt.Fprintf(&builder, "  run: %s\n", s.RunID)
		}
	} else if mutationResolvesRun(s.Command) {
		fmt.Fprintf(&builder, "  run: unresolved\n")
	}
	if s.LiveContext != "" {
		fmt.Fprintf(&builder, "  live_context: %s\n", s.LiveContext)
	}
	if len(s.Hosts) > 0 {
		fmt.Fprintf(&builder, "  hosts: %s\n", strings.Join(s.Hosts, ", "))
	}
	if len(s.Components) > 0 {
		fmt.Fprintf(&builder, "  components: %s\n", strings.Join(s.Components, ", "))
	}
	for _, note := range s.Notes {
		fmt.Fprintf(&builder, "  note: %s\n", note)
	}
	builder.WriteString("Proceed? [y/N]: ")
	return sign.RedactDefault(builder.String())
}

func confirmMutation(command string, globals globalOptions, dryRun, yes bool, rt *core.Runtime, runID string, details ...mutationDetails) error {
	if dryRun {
		return nil
	}
	if yes {
		if globals.JSON {
			return nil
		}
		var summary mutationSummary
		if runID != "" {
			summary = newMutationSummaryWithoutRunLookup(command, globals, rt, runID, details...)
		} else {
			summary = newMutationSummary(command, globals, rt, runID, details...)
		}
		plan := strings.TrimSuffix(summary.render(), "Proceed? [y/N]: ")
		fmt.Fprint(os.Stderr, plan)
		return nil
	}
	summary := newMutationSummary(command, globals, rt, runID, details...)
	if mutationResolvesRun(command) && strings.TrimSpace(summary.RunID) == "" {
		reason := "no eligible committed run found"
		if len(summary.Notes) > 0 {
			reason = strings.Join(summary.Notes, "; ")
		}
		return fmt.Errorf("%s requires a resolved run: %s (pass --run <id> or --dry-run)", command, reason)
	}
	fmt.Fprint(os.Stderr, summary.render())
	answer, err := readConfirmation()
	if err != nil {
		return fmt.Errorf("read confirmation: %w", err)
	}
	if !confirmationAccepted(answer) {
		return fmt.Errorf("%s aborted: confirmation declined", command)
	}
	return nil
}

func mutationResolvesRun(command string) bool {
	return command != "prune" && command != "repo rotate-key" && command != "sync --forget-unreachable-host"
}

func confirmationAccepted(answer string) bool {
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true
	default:
		return false
	}
}

func emitProgress(command string, globals globalOptions, message string) {
	if globals.JSON {
		return
	}
	fmt.Fprintf(os.Stderr, "fudgectl: %s: %s\n", command, sign.RedactDefault(message))
}

var progressHeartbeatInterval = 5 * time.Second

type progressTicker interface {
	C() <-chan time.Time
	Stop()
}

type realProgressTicker struct {
	ticker *time.Ticker
}

func (t realProgressTicker) C() <-chan time.Time { return t.ticker.C }
func (t realProgressTicker) Stop()               { t.ticker.Stop() }

var newProgressTicker = func(interval time.Duration) progressTicker {
	return realProgressTicker{ticker: time.NewTicker(interval)}
}

// startProgressHeartbeat writes timestamped elapsed-time lines to stderr while
// a long blocking operation runs. The returned stop function is idempotent and
// waits for the ticker goroutine to exit. JSON mode emits nothing.
func startProgressHeartbeat(ctx context.Context, command string, globals globalOptions) func() {
	if globals.JSON {
		return func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	interval := progressHeartbeatInterval
	if interval <= 0 {
		interval = time.Second
	}
	heartbeatCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := newProgressTicker(interval)
		defer ticker.Stop()
		started := time.Now()
		for {
			select {
			case <-heartbeatCtx.Done():
				return
			case <-ticker.C():
				elapsed := int(time.Since(started).Seconds())
				fmt.Fprintf(os.Stderr, "[%s] %s: waiting (%ds elapsed)\n",
					time.Now().Format("15:04:05"), command, elapsed)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}

func progressMessage(dryRun bool, action string) string {
	if dryRun {
		return action + " (dry-run)"
	}
	return action
}
