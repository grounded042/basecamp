package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/grounded042/basecamp/internal/control"
	"github.com/grounded042/basecamp/internal/execution"
)

func resolveControlStateDir(explicit string) (dir, source string) {
	if explicit != "" {
		return explicit, "-state"
	}
	if env := os.Getenv("BASECAMP_STATE"); env != "" {
		return env, "BASECAMP_STATE"
	}
	home, _ := os.UserHomeDir()
	if home != "" {
		serviceControl := filepath.Join(home, "control")
		if info, err := os.Lstat(control.Socket(serviceControl)); err == nil && info.Mode().Type() == os.ModeSocket {
			return serviceControl, "$HOME/control"
		}
		if info, err := os.Lstat(serviceControl); err == nil && info.IsDir() {
			if _, sockErr := os.Lstat(control.Socket(filepath.Join(home, ".basecamp"))); sockErr != nil {
				return serviceControl, "$HOME/control"
			}
		}
		return filepath.Join(home, ".basecamp"), "default ($HOME/.basecamp)"
	}
	return "", "default"
}

func defaultServeStateDir() string {
	if env := os.Getenv("BASECAMP_STATE"); env != "" {
		return env
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".basecamp")
}

func runControlServer(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("basecamp serve", flag.ContinueOnError)
	dir := flags.String("state", defaultServeStateDir(), "absolute private daemon state directory (or set BASECAMP_STATE)")
	standing := flags.Bool("allow-standing", false, "allow jobs with a registered standing policy")
	secrets := flags.String("secrets", "", "optional absolute private secrets root directory for read-only status diagnostics")
	deployment := flags.String("deployment", "", "root-controlled nix-darwin service configuration")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("usage: basecamp serve [-state DIR] [-secrets DIR] [-allow-standing]")
	}
	if *secrets != "" && (!filepath.IsAbs(*secrets) || filepath.Clean(*secrets) != *secrets) {
		return errors.New("expected a clean absolute secrets path")
	}
	runner := projectRunner{
		dir:           filepath.Join(*dir, "profiles"),
		secretsDir:    *secrets,
		allowStanding: *standing,
	}
	if *deployment != "" {
		cfg, err := loadDaemonConfig(*deployment)
		if err != nil {
			return err
		}
		runner.allowStanding, runner.toolPins = cfg.AllowStanding, &cfg.Tools
	}
	return control.Serve(ctx, *dir, runner)
}

type controlClientOptions struct {
	state      string
	format     string
	jsonOutput bool
}

func parseControlClientArgs(kind string, args []string) (controlClientOptions, []string, error) {
	var opts controlClientOptions
	opts.format = "auto"

	parseFlags := func(in []string) ([]string, error) {
		fs := flag.NewFlagSet("basecamp "+kind, flag.ContinueOnError)
		fs.SetOutput(os.Stderr)
		state := fs.String("state", opts.state, "absolute private daemon state directory (defaults to BASECAMP_STATE, $HOME/control, or $HOME/.basecamp)")
		format := fs.String("format", opts.format, "output format: auto, text, or json")
		jsonOut := fs.Bool("json", opts.jsonOutput, "emit machine-readable JSON (shorthand for -format json)")
		if err := fs.Parse(in); err != nil {
			return nil, err
		}
		opts.state = *state
		opts.format = *format
		opts.jsonOutput = *jsonOut
		return fs.Args(), nil
	}

	rest, err := parseFlags(args)
	if err != nil {
		return opts, nil, err
	}
	// Allow natural flag placement after the subcommand action (for example
	// `basecamp project inspect basecamp -json` or `basecamp job submit -json basecamp '...'`).
	// Never parse the task text argument of `job submit` as flags.
	var positional []string
	if len(rest) > 0 && (kind == "project" || kind == "job") {
		action := rest[0]
		positional = append(positional, action)
		afterAction, err := parseFlags(rest[1:])
		if err != nil {
			return opts, nil, err
		}
		if kind == "job" && action == "submit" {
			positional = append(positional, afterAction...)
		} else {
			for i := 0; i < len(afterAction); i++ {
				if strings.HasPrefix(afterAction[i], "-") {
					trailing, err := parseFlags(afterAction[i:])
					if err != nil {
						return opts, nil, err
					}
					positional = append(positional, trailing...)
					break
				}
				positional = append(positional, afterAction[i])
			}
		}
	} else {
		positional = rest
	}
	if opts.jsonOutput {
		if opts.format != "auto" && opts.format != "json" {
			return opts, nil, errors.New("cannot combine -json with -format text")
		}
		opts.format = "json"
	}
	switch opts.format {
	case "auto", "text", "json":
	default:
		return opts, nil, fmt.Errorf("invalid -format %q (expected auto, text, or json)", opts.format)
	}
	return opts, positional, nil
}

func useTextOutput(format string, out *os.File) bool {
	switch format {
	case "text":
		return true
	case "json":
		return false
	default:
		return out != nil && isTerminal(out)
	}
}

type operatorCommands struct {
	routineCmd string
	adminCmd   string
	stateFlag  string
}

func isSafeIdent(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func isSafeCleanAbsPath(s string) bool {
	if s == "" || !filepath.IsAbs(s) || filepath.Clean(s) != s {
		return false
	}
	return !strings.ContainsAny(s, " \t\r\n'\"\\$`")
}

func detectOperatorCommands(explicitState, resolvedDir, source string) operatorCommands {
	op := operatorCommands{
		routineCmd: "basecamp",
		adminCmd:   "basecamp",
	}
	if cmd := os.Getenv("BASECAMP_OPERATOR_COMMAND"); isSafeIdent(cmd) {
		op.routineCmd = cmd
	}
	svcUser := os.Getenv("BASECAMP_SERVICE_USER")
	svcHome := os.Getenv("BASECAMP_SERVICE_HOME")
	adminBin := os.Getenv("BASECAMP_ADMIN_BIN")
	if isSafeIdent(svcUser) && isSafeCleanAbsPath(svcHome) && isSafeCleanAbsPath(adminBin) && isSafeCleanAbsPath(resolvedDir) {
		op.adminCmd = fmt.Sprintf(
			"sudo -u %s -- /usr/bin/env -i HOME=%s USER=%s LOGNAME=%s SHELL=/usr/bin/false PATH=/usr/bin:/bin:/usr/sbin:/sbin BASECAMP_STATE=%s %s",
			svcUser, svcHome, svcUser, svcUser, resolvedDir, adminBin,
		)
	}
	if explicitState != "" && source == "-state" && isSafeCleanAbsPath(resolvedDir) {
		op.stateFlag = resolvedDir
	}
	return op
}

func (op operatorCommands) routine(args ...string) string {
	cmd := op.routineCmd
	if cmd == "" {
		cmd = "basecamp"
	}
	if len(args) == 0 {
		return cmd
	}
	parts := []string{cmd, args[0]}
	if op.stateFlag != "" {
		parts = append(parts, "-state", op.stateFlag)
	}
	parts = append(parts, args[1:]...)
	return strings.Join(parts, " ")
}

func (op operatorCommands) admin(args ...string) string {
	cmd := op.adminCmd
	if cmd == "" {
		cmd = "basecamp"
	}
	if len(args) == 0 {
		return cmd
	}
	parts := []string{cmd, args[0]}
	if op.stateFlag != "" && cmd == "basecamp" && args[0] == "standing" {
		parts = append(parts, "-state", op.stateFlag)
	}
	parts = append(parts, args[1:]...)
	return strings.Join(parts, " ")
}

func (op operatorCommands) adaptHint(hint string) string {
	if hint == "" {
		return ""
	}
	out := hint
	for _, sub := range []string{"project", "job", "status", "reviews"} {
		old := "'basecamp " + sub
		replacement := "'" + op.routine(sub)
		out = strings.ReplaceAll(out, old, replacement)
	}
	for _, sub := range []string{"standing", "subscription"} {
		old := "'basecamp " + sub
		replacement := "'" + op.admin(sub)
		out = strings.ReplaceAll(out, old, replacement)
	}
	return out
}

func runControlClient(ctx context.Context, kind string, args []string) error {
	opts, pos, err := parseControlClientArgs(kind, args)
	if err != nil {
		return err
	}
	dir, source := resolveControlStateDir(opts.state)
	if dir == "" || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return errors.New("expected a clean absolute control state path (pass -state or set BASECAMP_STATE)")
	}
	method, path, input, watch, err := controlRoute(kind, pos)
	if err != nil {
		return err
	}
	op := detectOperatorCommands(opts.state, dir, source)
	textMode := useTextOutput(opts.format, os.Stdout)
	if watch {
		return watchJob(ctx, dir, source, path, !textMode && opts.format == "json", op)
	}
	if kind == "job" && pos[0] == "logs" {
		err := control.StreamLogs(ctx, dir, path, func(log io.Reader) error {
			if textMode {
				return printJobLogStream(os.Stdout, log)
			}
			_, err := io.Copy(os.Stdout, log)
			return err
		})
		if err != nil {
			return describeControlError(dir, source, err, op)
		}
		return nil
	}
	raw, err := control.Request(ctx, dir, method, path, input)
	if err != nil {
		return describeControlError(dir, source, err, op)
	}
	if !textMode {
		return writeIndentedJSON(os.Stdout, raw)
	}
	return renderControlText(ctx, os.Stdout, dir, kind, pos, raw, op)
}

func writeIndentedJSON(w io.Writer, raw []byte) error {
	var formatted bytes.Buffer
	if err := json.Indent(&formatted, raw, "", "  "); err != nil {
		return err
	}
	if formatted.Len() == 0 || formatted.Bytes()[formatted.Len()-1] != '\n' {
		formatted.WriteByte('\n')
	}
	_, err := formatted.WriteTo(w)
	return err
}

func describeControlError(dir, source string, err error, op operatorCommands) error {
	var apiErr *control.APIError
	if errors.As(err, &apiErr) {
		var b strings.Builder
		b.WriteString(apiErr.Error())
		if apiErr.Code != "" {
			fmt.Fprintf(&b, "\n  code:    %s", apiErr.Code)
		}
		if len(apiErr.Reasons) > 0 {
			fmt.Fprintf(&b, "\n  reasons: %s", strings.Join(apiErr.Reasons, ", "))
		}
		if hint := op.adaptHint(apiErr.Hint); hint != "" {
			fmt.Fprintf(&b, "\n  next:    %s", hint)
		}
		return errors.New(b.String())
	}
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) ||
		strings.Contains(err.Error(), "expected an owner-owned") {
		return fmt.Errorf("cannot access Basecamp control state at %q (from %s): %w\n  next: if operating a dedicated-account service, run via the configured operator wrapper (for example 'basecamp-ctl') or dedicated service account context; do not weaken directory or socket permissions", dir, source, err)
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
		return fmt.Errorf("no Basecamp control daemon reachable at %q (from %s): %w\n  next: confirm the daemon is running, pass -state / BASECAMP_STATE, or run via the configured operator wrapper (for example 'basecamp-ctl')", dir, source, err)
	}
	return err
}

func controlRoute(kind string, args []string) (method, path string, body any, watch bool, err error) {
	usage := errors.New("use status, project list|register|inspect|pause|resume|jobs|reviews, job submit|inspect|logs|watch|cancel|ack, or reviews (flags: -state, -json, -format)")
	if kind == "status" && len(args) == 0 {
		return "GET", "/status", nil, false, nil
	}
	if kind == "reviews" && len(args) == 0 {
		return "GET", "/reviews", nil, false, nil
	}
	if kind == "project" && len(args) == 1 && args[0] == "list" {
		return "GET", "/projects", nil, false, nil
	}
	if len(args) < 2 || !control.ValidID(args[1]) {
		return "", "", nil, false, usage
	}
	project := "/projects/" + args[1]
	if kind == "project" && len(args) == 2 {
		switch action := args[0]; action {
		case "register":
			return "POST", "/projects", map[string]string{"id": args[1]}, false, nil
		case "inspect":
			return "GET", project, nil, false, nil
		case "pause", "resume":
			return "POST", project + "/" + action, nil, false, nil
		case "jobs", "reviews":
			return "GET", project + "/" + action, nil, false, nil
		}
	}
	if kind != "job" || len(args) != 3 {
		return "", "", nil, false, usage
	}
	if args[0] == "submit" {
		return "POST", project + "/jobs", map[string]string{"task": args[2]}, false, nil
	}
	if !hexDigest(args[2], 24) {
		return "", "", nil, false, errors.New("expected the full 24-hex job ID")
	}
	job := project + "/jobs/" + args[2]
	switch action := args[0]; action {
	case "inspect", "watch":
		return "GET", job, nil, action == "watch", nil
	case "logs":
		return "GET", job + "/logs", nil, false, nil
	case "cancel", "ack":
		return "POST", job + "/" + action, nil, false, nil
	}
	return "", "", nil, false, usage
}

func watchJob(ctx context.Context, dir, source, path string, jsonLines bool, op operatorCommands) error {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	type eventKey struct {
		time    time.Time
		message string
	}
	type watchUsageKey struct {
		completed   int
		failed      int
		interrupted int
		retries     int
		tokens      int64
		hasTokens   bool
		quotaCode   string
	}
	var lastUsage watchUsageKey
	var printedUsage bool
	seen := make(map[eventKey]bool)
	for {
		raw, err := control.Request(ctx, dir, "GET", path, nil)
		if err != nil {
			return describeControlError(dir, source, err, op)
		}
		var j control.Job
		if err := json.Unmarshal(raw, &j); err != nil {
			return err
		}
		current := make(map[eventKey]bool, len(j.Events))
		for _, e := range j.Events {
			key := eventKey{e.Time, e.Message}
			current[key] = true
			if seen[key] {
				continue
			}
			if jsonLines {
				line, err := json.Marshal(e)
				if err != nil {
					return err
				}
				fmt.Println(string(line))
			} else if e.Execution == nil || e.Execution.Stage != execution.Provider ||
				(e.Execution.Outcome != execution.Dispatched && e.Execution.Outcome != execution.Forwarded) {
				fmt.Printf("%s %s\n", e.Time.Format(time.RFC3339), e.Message)
			}
		}
		seen = current
		if !jsonLines && j.Inference != nil {
			cur := watchUsageKey{
				completed:   j.Inference.ResponsesCompleted,
				failed:      j.Inference.ResponsesFailed,
				interrupted: j.Inference.ResponsesInterrupted,
				retries:     j.Inference.Retries,
				quotaCode:   j.Inference.QuotaErrorCode,
			}
			if j.Inference.TotalTokens != nil {
				cur.tokens = *j.Inference.TotalTokens
				cur.hasTokens = true
			}
			meaningful := cur.completed > 0 || cur.failed > 0 || cur.interrupted > 0 || cur.hasTokens || cur.quotaCode != ""
			if meaningful && (!printedUsage || cur != lastUsage) {
				fmt.Printf("%s %s\n", time.Now().UTC().Format(time.RFC3339), formatWatchUsageLine(j.Inference))
				lastUsage = cur
				printedUsage = true
			}
		}
		switch j.Status {
		case control.Queued, control.Checking, control.Running, control.Canceling:
		default:
			if !jsonLines && j.Review != nil && j.Review.URL != "" {
				fmt.Println(j.Review.URL)
			}
			if j.Status == control.Succeeded {
				return nil
			}
			if j.Failure != nil {
				if j.Failure.Reason == execution.ProviderUsageExhausted {
					code := ""
					if j.Inference != nil && j.Inference.QuotaErrorCode != "" {
						code = " [" + j.Inference.QuotaErrorCode + "]"
					}
					return fmt.Errorf("job ended with status %s: subscription usage limit reached%s. Check ChatGPT Settings -> Usage before retrying. See %s",
						j.Status, code, op.routine("job", "logs", j.Project, j.ID))
				}
				return fmt.Errorf("job ended with status %s (%s). See %s", j.Status, j.Failure.String(), op.routine("job", "logs", j.Project, j.ID))
			}
			return fmt.Errorf("job ended with status %s", j.Status)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func renderControlText(ctx context.Context, w io.Writer, dir, kind string, args []string, raw []byte, op operatorCommands) error {
	now := time.Now().UTC()
	switch kind {
	case "status":
		var st control.Status
		if err := json.Unmarshal(raw, &st); err != nil {
			return err
		}
		var projects []control.ProjectView
		if pRaw, err := control.Request(ctx, dir, "GET", "/projects", nil); err == nil {
			_ = json.Unmarshal(pRaw, &projects)
		}
		return formatStatusText(w, st, projects, now, op)
	case "reviews":
		var reviews []control.Job
		if err := json.Unmarshal(raw, &reviews); err != nil {
			return err
		}
		return formatReviewsText(w, "", reviews, op)
	case "project":
		switch args[0] {
		case "list":
			var projects []control.ProjectView
			if err := json.Unmarshal(raw, &projects); err != nil {
				return err
			}
			return formatProjectListText(w, projects, now, op)
		case "inspect":
			var pv control.ProjectView
			if err := json.Unmarshal(raw, &pv); err != nil {
				return err
			}
			return formatProjectInspectText(w, pv, now, op)
		case "register", "pause", "resume":
			var pv control.ProjectView
			if err := json.Unmarshal(raw, &pv); err != nil {
				return err
			}
			return formatProjectActionText(w, args[0], pv, now, op)
		case "jobs":
			var jobs []control.Job
			if err := json.Unmarshal(raw, &jobs); err != nil {
				return err
			}
			return formatJobListText(w, args[1], jobs)
		case "reviews":
			var reviews []control.Job
			if err := json.Unmarshal(raw, &reviews); err != nil {
				return err
			}
			return formatReviewsText(w, args[1], reviews, op)
		}
	case "job":
		switch args[0] {
		case "submit":
			var j control.Job
			if err := json.Unmarshal(raw, &j); err != nil {
				return err
			}
			return formatJobSubmittedText(w, j, op)
		case "inspect":
			var j control.Job
			if err := json.Unmarshal(raw, &j); err != nil {
				return err
			}
			return formatJobInspectText(w, j, op)
		case "logs":
			var events []control.Event
			if err := json.Unmarshal(raw, &events); err != nil {
				return err
			}
			return formatJobLogsText(w, events)
		case "cancel", "ack":
			var j control.Job
			if err := json.Unmarshal(raw, &j); err != nil {
				return err
			}
			return formatJobActionText(w, args[0], j)
		}
	}
	return writeIndentedJSON(w, raw)
}

func formatStatusText(w io.Writer, st control.Status, projects []control.ProjectView, now time.Time, op operatorCommands) error {
	fmt.Fprintf(w, "Basecamp status\n")
	fmt.Fprintf(w, "  state:          %s\n", st.StateDir)
	standingMode := "disabled"
	if st.AllowStanding {
		standingMode = "enabled"
	}
	fmt.Fprintf(w, "  standing mode:  %s\n", standingMode)
	if st.Credentials != nil {
		fmt.Fprintf(w, "  credentials:    siwc=%s, github_app_key=%s\n", st.Credentials.SIWC, st.Credentials.GitHubAppKey)
	} else {
		fmt.Fprintf(w, "  credentials:    unconfigured (-secrets not set)\n")
	}
	if storage := st.TartStorage; storage != nil {
		fmt.Fprintf(w, "  Tart storage:   %s", storage.State)
		if storage.Path != "" {
			fmt.Fprintf(w, " (%s)", storage.Path)
		}
		fmt.Fprintln(w)
		if storage.Detail != "" {
			fmt.Fprintf(w, "    %s\n", storage.Detail)
		}
		if storage.Hint != "" {
			fmt.Fprintf(w, "    %s\n", storage.Hint)
		}
	}
	if st.StandingReady {
		fmt.Fprintf(w, "  standing ready: yes\n")
	} else {
		fmt.Fprintf(w, "  standing ready: no (%s)\n", strings.Join(st.StandingBlockedReasons, ", "))
	}
	fmt.Fprintf(w, "  summary:        %d project(s), %d job(s) (%d active), %d pending review(s)\n",
		st.Projects, st.Jobs, st.ActiveJobs, st.PendingReviews)
	if len(projects) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "Projects")
		for _, pv := range projects {
			writeProjectSummaryLine(w, pv, now, op)
		}
	}
	return nil
}

func projectReadinessState(pv control.ProjectView) string {
	switch {
	case pv.Paused && (pv.Profile == nil || !pv.Profile.Allowed):
		return "paused,blocked"
	case pv.Paused:
		return "paused"
	case pv.Profile == nil || !pv.Profile.Allowed || len(pv.BlockedReasons) > 0:
		return "blocked"
	default:
		return "ready"
	}
}

func writeProjectSummaryLine(w io.Writer, pv control.ProjectView, now time.Time, op operatorCommands) {
	state := projectReadinessState(pv)
	if pv.Profile == nil {
		fmt.Fprintf(w, "  %-16s %-14s unavailable\n", pv.ID, state)
		if len(pv.BlockedReasons) > 0 {
			fmt.Fprintf(w, "    reasons: %s\n", strings.Join(pv.BlockedReasons, ", "))
		}
		if hint := op.adaptHint(pv.Hint); hint != "" {
			fmt.Fprintf(w, "    next:    %s\n", hint)
		}
		return
	}
	p := pv.Profile
	if p.Mode == "standing" {
		repo := p.Repository
		if repo == "" {
			repo = "-"
		}
		scope := p.Scope
		if scope == "" {
			scope = "paths"
		}
		fmt.Fprintf(w, "  %-16s %-14s standing  %s  scope=%s  attempts %d/%d (%d left)  %s\n",
			pv.ID, state, repo, scope, p.AttemptsUsed, p.AttemptLimit, p.AttemptsRemaining, formatExpiryShort(p.ExpiresAt, now))
	} else {
		fmt.Fprintf(w, "  %-16s %-14s %s\n", pv.ID, state, p.Mode)
	}
	if len(pv.BlockedReasons) > 0 {
		fmt.Fprintf(w, "    reasons: %s\n", strings.Join(pv.BlockedReasons, ", "))
	}
	if hint := op.adaptHint(pv.Hint); hint != "" {
		fmt.Fprintf(w, "    next:    %s\n", hint)
	}
}

func formatProjectListText(w io.Writer, projects []control.ProjectView, now time.Time, op operatorCommands) error {
	if len(projects) == 0 {
		fmt.Fprintln(w, "No projects registered.")
		return nil
	}
	for _, pv := range projects {
		writeProjectSummaryLine(w, pv, now, op)
	}
	return nil
}

func formatProjectInspectText(w io.Writer, pv control.ProjectView, now time.Time, op operatorCommands) error {
	fmt.Fprintf(w, "Project: %s\n", pv.ID)
	pauseState := "active"
	if pv.Paused {
		pauseState = "paused"
	}
	fmt.Fprintf(w, "  readiness:      %s (%s)\n", projectReadinessState(pv), pauseState)
	if pv.Profile == nil {
		fmt.Fprintf(w, "  profile error:  %s\n", pv.Blocked)
	} else {
		p := pv.Profile
		fmt.Fprintf(w, "  mode:           %s\n", p.Mode)
		if p.Mode == "standing" {
			if p.Repository != "" {
				fmt.Fprintf(w, "  repository:     %s (id %d)\n", p.Repository, p.RepositoryID)
			}
			target := p.TargetBranch
			if target == "" {
				target = "(repository default branch)"
			}
			fmt.Fprintf(w, "  target branch:  %s\n", target)
			if p.Model != "" {
				fmt.Fprintf(w, "  model:          %s\n", p.Model)
			} else {
				fmt.Fprintf(w, "  model:          (not configured)\n")
			}
			if p.StandingPolicy != "" {
				fmt.Fprintf(w, "  policy:         %s\n", p.StandingPolicy)
			}
			scope := p.Scope
			if scope == "" {
				scope = "paths"
			}
			if scope == "repository" {
				fmt.Fprintf(w, "  scope:          repository (draft PR proposals only; no merge/deploy/host execution)\n")
			} else {
				fmt.Fprintf(w, "  scope:          %s\n", scope)
			}
			if len(p.AllowedPaths) > 0 {
				fmt.Fprintf(w, "  allowed paths:  %s\n", strings.Join(p.AllowedPaths, ", "))
			}
			fmt.Fprintf(w, "  attempts:       %d/%d used (%d remaining)\n", p.AttemptsUsed, p.AttemptLimit, p.AttemptsRemaining)
			fmt.Fprintf(w, "  expires:        %s\n", formatExpiryLong(p.ExpiresAt, now))
			fmt.Fprintf(w, "  limits:         %s\n", formatBudgetSummary(p.Budget))
		} else {
			fmt.Fprintf(w, "  limits:         %s\n", formatBudgetSummary(p.Budget))
		}
	}
	if pv.Usage != nil && pv.Usage.JobsTotal > 0 {
		writeProjectUsageText(w, pv.Usage)
	}
	if len(pv.BlockedReasons) > 0 {
		fmt.Fprintf(w, "  blocked:        %s\n", strings.Join(pv.BlockedReasons, ", "))
	}
	if hint := op.adaptHint(pv.Hint); hint != "" {
		fmt.Fprintf(w, "  next:           %s\n", hint)
	}
	return nil
}

func formatProjectActionText(w io.Writer, action string, pv control.ProjectView, now time.Time, op operatorCommands) error {
	verb := map[string]string{"register": "Registered", "pause": "Paused", "resume": "Resumed"}[action]
	if verb == "" {
		verb = action
	}
	mode := "unavailable"
	if pv.Profile != nil {
		mode = pv.Profile.Mode
	}
	fmt.Fprintf(w, "%s project %q (mode: %s, readiness: %s)\n", verb, pv.ID, mode, projectReadinessState(pv))
	if pv.Profile != nil && pv.Profile.Mode == "standing" {
		fmt.Fprintf(w, "  attempts: %d/%d used (%d remaining), %s\n",
			pv.Profile.AttemptsUsed, pv.Profile.AttemptLimit, pv.Profile.AttemptsRemaining,
			formatExpiryShort(pv.Profile.ExpiresAt, now))
	}
	if len(pv.BlockedReasons) > 0 {
		fmt.Fprintf(w, "  blocked:  %s\n", strings.Join(pv.BlockedReasons, ", "))
	}
	if hint := op.adaptHint(pv.Hint); hint != "" {
		fmt.Fprintf(w, "  next:     %s\n", hint)
	}
	return nil
}

func formatJobListText(w io.Writer, project string, jobs []control.Job) error {
	if len(jobs) == 0 {
		fmt.Fprintf(w, "No jobs recorded for project %q.\n", project)
		return nil
	}
	for _, j := range jobs {
		var extras []string
		if j.InferenceDispatched > 0 || j.InferenceForwarded > 0 {
			extras = append(extras, fmt.Sprintf("inference %d/%d", j.InferenceDispatched, j.InferenceForwarded))
		}
		if j.Review != nil {
			if j.Review.URL != "" {
				extras = append(extras, "pr "+j.Review.URL)
			} else {
				extras = append(extras, "review "+j.Review.Kind)
			}
		}
		if j.Failure != nil {
			extras = append(extras, fmt.Sprintf("failed %s/%s", j.Failure.Stage, j.Failure.Reason))
		}
		suffix := ""
		if len(extras) > 0 {
			suffix = "  " + strings.Join(extras, "  ")
		}
		fmt.Fprintf(w, "%s  %-11s  %s%s\n", j.ID, j.Status, j.Created.UTC().Format(time.RFC3339), suffix)
	}
	return nil
}

func formatReviewsText(w io.Writer, project string, reviews []control.Job, op operatorCommands) error {
	if len(reviews) == 0 {
		if project != "" {
			fmt.Fprintf(w, "No pending reviews for project %q.\n", project)
		} else {
			fmt.Fprintln(w, "No pending reviews.")
		}
		return nil
	}
	for _, j := range reviews {
		target := "(mock review)"
		kind := "review"
		if j.Review != nil {
			kind = j.Review.Kind
			if j.Review.URL != "" {
				target = j.Review.URL
			}
		}
		fmt.Fprintf(w, "%-16s  %s  %-6s  %s\n", j.Project, j.ID, kind, target)
	}
	fmt.Fprintf(w, "Acknowledge locally with '%s' (leaves GitHub review state unchanged).\n",
		op.routine("job", "ack", "<project>", "<job-id>"))
	return nil
}

func formatJobSubmittedText(w io.Writer, j control.Job, op operatorCommands) error {
	fmt.Fprintf(w, "Submitted job %s for project %q\n", j.ID, j.Project)
	fmt.Fprintf(w, "  status:  %s\n", j.Status)
	if j.Repository != "" {
		branch := j.PublishBranch
		if branch == "" {
			branch = "-"
		}
		fmt.Fprintf(w, "  target:  %s (branch %s)\n", j.Repository, branch)
	}
	fmt.Fprintf(w, "  watch:   %s\n", op.routine("job", "watch", j.Project, j.ID))
	return nil
}

func formatJobInspectText(w io.Writer, j control.Job, op operatorCommands) error {
	fmt.Fprintf(w, "Job: %s (project %s)\n", j.ID, j.Project)
	fmt.Fprintf(w, "  status:     %s\n", j.Status)
	if j.Repository != "" {
		target := j.TargetBranch
		if target == "" {
			target = "(repository default branch)"
		}
		fmt.Fprintf(w, "  repository: %s -> %s\n", j.Repository, target)
	}
	if j.PublishBranch != "" {
		fmt.Fprintf(w, "  branch:     %s\n", j.PublishBranch)
	}
	fmt.Fprintf(w, "  created:    %s\n", j.Created.UTC().Format(time.RFC3339))
	if !j.Started.IsZero() {
		fmt.Fprintf(w, "  started:    %s\n", j.Started.UTC().Format(time.RFC3339))
	}
	if !j.Ended.IsZero() {
		fmt.Fprintf(w, "  ended:      %s\n", j.Ended.UTC().Format(time.RFC3339))
	}
	if j.DurationSeconds != nil {
		dur := formatJobDuration(*j.DurationSeconds)
		if j.Ended.IsZero() {
			dur += " (running)"
		}
		fmt.Fprintf(w, "  duration:   %s\n", dur)
	}
	if j.Inference != nil {
		writeJobInferenceText(w, j.Inference)
	} else if j.Standing || j.InferenceDispatched > 0 || j.InferenceForwarded > 0 {
		fmt.Fprintf(w, "  inference:  %d dispatched, %d forwarded (token usage unavailable)\n", j.InferenceDispatched, j.InferenceForwarded)
	}
	if j.Failure != nil {
		fmt.Fprintf(w, "  failure:    %s\n", j.Failure.String())
		if j.Failure.Reason == execution.ProviderUsageExhausted {
			fmt.Fprintf(w, "  next:       check ChatGPT Settings -> Usage (https://chatgpt.com/settings/usage) before retrying\n")
		}
	}
	if j.Review != nil {
		url := j.Review.URL
		if url == "" {
			url = "(no URL)"
		}
		ack := "pending"
		if !j.Review.Acknowledged.IsZero() {
			ack = "acknowledged " + j.Review.Acknowledged.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(w, "  review:     %s %s (%s)\n", j.Review.Kind, url, ack)
	}
	fmt.Fprintf(w, "  events:     %d (view with '%s')\n", len(j.Events), op.routine("job", "logs", j.Project, j.ID))
	return nil
}

func formatJobLogsText(w io.Writer, events []control.Event) error {
	if len(events) == 0 {
		fmt.Fprintln(w, "No events recorded.")
		return nil
	}
	for _, e := range events {
		fmt.Fprintf(w, "%s  %s\n", e.Time.UTC().Format(time.RFC3339), e.Message)
	}
	return nil
}

func printJobLogStream(w io.Writer, in io.Reader) error {
	decoder := json.NewDecoder(in)
	if open, err := decoder.Token(); err != nil || open != json.Delim('[') {
		return errors.New("invalid log stream")
	}
	if !decoder.More() {
		return formatJobLogsText(w, nil)
	}
	for decoder.More() {
		var event control.Event
		if err := decoder.Decode(&event); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "%s  %s\n", event.Time.UTC().Format(time.RFC3339), event.Message); err != nil {
			return err
		}
	}
	_, err := decoder.Token()
	return err
}

func formatJobActionText(w io.Writer, action string, j control.Job) error {
	switch action {
	case "cancel":
		fmt.Fprintf(w, "Job %s in project %q is now %s.\n", j.ID, j.Project, j.Status)
	case "ack":
		fmt.Fprintf(w, "Acknowledged review for job %s in project %q (GitHub review state unchanged).\n", j.ID, j.Project)
	default:
		fmt.Fprintf(w, "Job %s: %s\n", j.ID, j.Status)
	}
	return nil
}

func formatBudgetSummary(b control.Budget) string {
	var parts []string
	if b.MaxTaskSeconds != nil && *b.MaxTaskSeconds > 0 {
		parts = append(parts, fmt.Sprintf("max_task_seconds=%d", *b.MaxTaskSeconds))
	}
	if b.MaxInferenceRequests != nil && *b.MaxInferenceRequests > 0 {
		parts = append(parts, fmt.Sprintf("max_inference_requests=%d", *b.MaxInferenceRequests))
	}
	if len(parts) == 0 {
		return "none configured"
	}
	return strings.Join(parts, ", ")
}

func formatExpiryShort(expires time.Time, now time.Time) string {
	if expires.IsZero() {
		return "expires unset"
	}
	if !now.Before(expires) {
		return fmt.Sprintf("expired %s ago", formatCompactDuration(now.Sub(expires)))
	}
	return fmt.Sprintf("expires in %s", formatCompactDuration(expires.Sub(now)))
}

func formatExpiryLong(expires time.Time, now time.Time) string {
	if expires.IsZero() {
		return "(unset)"
	}
	ts := expires.UTC().Format(time.RFC3339)
	if !now.Before(expires) {
		return fmt.Sprintf("%s (expired %s ago)", ts, formatCompactDuration(now.Sub(expires)))
	}
	return fmt.Sprintf("%s (in %s)", ts, formatCompactDuration(expires.Sub(now)))
}

func formatCompactDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", max(0, int(d.Seconds())))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	if d < 48*time.Hour {
		hours := int(d.Hours())
		mins := int(d.Minutes()) % 60
		if mins == 0 {
			return fmt.Sprintf("%dh", hours)
		}
		return fmt.Sprintf("%dh%dm", hours, mins)
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	if hours == 0 {
		return fmt.Sprintf("%dd", days)
	}
	return fmt.Sprintf("%dd%dh", days, hours)
}

func formatJobDuration(seconds float64) string {
	if seconds < 0 {
		seconds = 0
	}
	if seconds < 1 {
		return fmt.Sprintf("%.2fs", seconds)
	}
	d := time.Duration(seconds * float64(time.Second)).Round(time.Second)
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
	if d < time.Hour {
		m := int(d.Minutes())
		s := int(d.Seconds()) % 60
		if s == 0 {
			return fmt.Sprintf("%dm", m)
		}
		return fmt.Sprintf("%dm%ds", m, s)
	}
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if s == 0 {
		return fmt.Sprintf("%dh%dm", h, m)
	}
	return fmt.Sprintf("%dh%dm%ds", h, m, s)
}

func formatIntWithCommas(n int64) string {
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var b strings.Builder
	rem := len(s) % 3
	if rem > 0 {
		b.WriteString(s[:rem])
	}
	for i := rem; i < len(s); i += 3 {
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(s[i : i+3])
	}
	return b.String()
}

func formatTokenSummary(status execution.UsageStatus, input, cached, uncached, output, reasoning, total *int64, hitRate *float64, withUsage, withoutUsage int) string {
	if status == execution.UsageUnavailable || (input == nil && output == nil && total == nil) {
		return "unavailable"
	}
	var parts []string
	if total != nil {
		parts = append(parts, "total "+formatIntWithCommas(*total))
	}
	if input != nil {
		inStr := "in " + formatIntWithCommas(*input)
		if cached != nil && uncached != nil {
			detail := fmt.Sprintf("%s cached / %s uncached", formatIntWithCommas(*cached), formatIntWithCommas(*uncached))
			if hitRate != nil {
				detail += fmt.Sprintf(", %.1f%% hit", *hitRate*100)
			}
			inStr += " (" + detail + ")"
		} else if cached != nil {
			inStr += fmt.Sprintf(" (%s cached, partial cache detail)", formatIntWithCommas(*cached))
		}
		parts = append(parts, inStr)
	}
	if output != nil {
		outStr := "out " + formatIntWithCommas(*output)
		if reasoning != nil {
			outStr += fmt.Sprintf(" (reasoning %s)", formatIntWithCommas(*reasoning))
		}
		parts = append(parts, outStr)
	}
	suffix := string(status)
	if status == execution.UsagePartial && withoutUsage > 0 {
		suffix = fmt.Sprintf("partial: %d/%d responses with usage", withUsage, withUsage+withoutUsage)
	}
	if suffix != "" {
		return strings.Join(parts, " | ") + " [" + suffix + "]"
	}
	return strings.Join(parts, " | ")
}

func writeJobInferenceText(w io.Writer, u *execution.InferenceUsage) {
	if u.Model != "" || u.ReasoningEffort != "" {
		model := u.Model
		if model == "" {
			model = "(unspecified)"
		}
		effort := u.ReasoningEffort
		if effort == "" {
			effort = "default"
		}
		line := fmt.Sprintf("%s (effort: %s)", model, effort)
		if u.ServerModel != "" && u.ServerModel != u.Model {
			line += fmt.Sprintf(" [server: %s]", u.ServerModel)
		}
		fmt.Fprintf(w, "  model:      %s\n", line)
	}
	fmt.Fprintf(w, "  inference:  %d dispatched, %d completed, %d failed, %d interrupted, %d retries\n",
		u.RequestsDispatched, u.ResponsesCompleted, u.ResponsesFailed, u.ResponsesInterrupted, u.Retries)
	fmt.Fprintf(w, "  tokens:     %s\n", formatTokenSummary(
		u.UsageStatus, u.InputTokens, u.CachedInputTokens, u.UncachedInputTokens,
		u.OutputTokens, u.ReasoningTokens, u.TotalTokens, u.InputCacheHitRate,
		u.ResponsesWithUsage, u.ResponsesWithoutUsage,
	))
	if u.CurrentContextTokens != nil || u.PeakContextTokens != nil {
		var ctxParts []string
		if u.CurrentContextTokens != nil {
			s := "current " + formatIntWithCommas(*u.CurrentContextTokens)
			if u.ContextWindowTokens != nil && *u.ContextWindowTokens > 0 && u.CurrentContextUtilization != nil {
				s += fmt.Sprintf("/%s (%.1f%%)", formatIntWithCommas(*u.ContextWindowTokens), *u.CurrentContextUtilization*100)
			}
			ctxParts = append(ctxParts, s)
		}
		if u.PeakContextTokens != nil {
			s := "peak " + formatIntWithCommas(*u.PeakContextTokens)
			if u.ContextWindowTokens != nil && *u.ContextWindowTokens > 0 && u.PeakContextUtilization != nil {
				s += fmt.Sprintf("/%s (%.1f%%)", formatIntWithCommas(*u.ContextWindowTokens), *u.PeakContextUtilization*100)
			}
			ctxParts = append(ctxParts, s)
		}
		if u.ContextWindowTokens == nil {
			ctxParts = append(ctxParts, "window unavailable")
		}
		if u.ContextCompactions > 0 {
			ctxParts = append(ctxParts, fmt.Sprintf("%d compaction(s)", u.ContextCompactions))
		}
		fmt.Fprintf(w, "  context:    %s\n", strings.Join(ctxParts, ", "))
	}
	if u.QuotaErrorCode != "" || u.RateLimits != nil {
		var qParts []string
		if u.QuotaErrorCode != "" {
			qParts = append(qParts, fmt.Sprintf("exhausted (%s)", u.QuotaErrorCode))
		}
		if rlText := formatRateLimitsText(u.RateLimits); rlText != "" {
			qParts = append(qParts, rlText)
		}
		if len(qParts) > 0 {
			fmt.Fprintf(w, "  quota:      %s\n", strings.Join(qParts, "; "))
		}
	}
}

func writeProjectUsageText(w io.Writer, u *control.ProjectUsage) {
	summary := fmt.Sprintf("%d job(s) (%d with inference", u.JobsTotal, u.JobsWithInference)
	if u.TotalDurationSeconds > 0 {
		summary += ", total duration " + formatJobDuration(u.TotalDurationSeconds)
	}
	summary += ")"
	fmt.Fprintf(w, "  usage:          %s\n", summary)
	if u.JobsWithInference > 0 || u.RequestsDispatched > 0 {
		fmt.Fprintf(w, "    requests:     %d dispatched, %d completed, %d failed, %d interrupted, %d retries\n",
			u.RequestsDispatched, u.ResponsesCompleted, u.ResponsesFailed, u.ResponsesInterrupted, u.Retries)
		tokLine := formatTokenSummary(
			u.UsageStatus, u.InputTokens, u.CachedInputTokens, u.UncachedInputTokens,
			u.OutputTokens, u.ReasoningTokens, u.TotalTokens, u.InputCacheHitRate,
			u.JobsWithTokenUsage, u.JobsWithIncompleteUsage,
		)
		if u.UsageStatus == execution.UsagePartial && u.JobsWithIncompleteUsage > 0 {
			tokLine = strings.Replace(tokLine, "responses with usage", "jobs with token usage", 1)
		}
		fmt.Fprintf(w, "    tokens:       %s\n", tokLine)
		if u.PeakContextTokens != nil {
			fmt.Fprintf(w, "    peak context: %s tokens\n", formatIntWithCommas(*u.PeakContextTokens))
		}
		if rlText := formatRateLimitsText(u.LatestRateLimits); rlText != "" {
			fmt.Fprintf(w, "    quota:        %s\n", rlText)
		}
	}
}

func formatWatchUsageLine(u *execution.InferenceUsage) string {
	var parts []string
	parts = append(parts, fmt.Sprintf("Usage: %d req (%d ok, %d failed, %d interrupted, %d retries)",
		u.RequestsDispatched, u.ResponsesCompleted, u.ResponsesFailed, u.ResponsesInterrupted, u.Retries))
	if u.UsageStatus != execution.UsageUnavailable && (u.InputTokens != nil || u.OutputTokens != nil) {
		var tokParts []string
		if u.InputTokens != nil {
			s := formatIntWithCommas(*u.InputTokens) + " in"
			if u.InputCacheHitRate != nil {
				s += fmt.Sprintf(" (%.1f%% cached)", *u.InputCacheHitRate*100)
			}
			tokParts = append(tokParts, s)
		}
		if u.OutputTokens != nil {
			s := formatIntWithCommas(*u.OutputTokens) + " out"
			if u.ReasoningTokens != nil && *u.ReasoningTokens > 0 {
				s += fmt.Sprintf(" (%s reasoning)", formatIntWithCommas(*u.ReasoningTokens))
			}
			tokParts = append(tokParts, s)
		}
		parts = append(parts, "tokens: "+strings.Join(tokParts, ", "))
	} else {
		parts = append(parts, "tokens: unavailable")
	}
	if u.CurrentContextTokens != nil {
		s := "ctx: " + formatIntWithCommas(*u.CurrentContextTokens)
		if u.ContextWindowTokens != nil && *u.ContextWindowTokens > 0 && u.CurrentContextUtilization != nil {
			s += fmt.Sprintf("/%s (%.1f%%)", formatIntWithCommas(*u.ContextWindowTokens), *u.CurrentContextUtilization*100)
		}
		parts = append(parts, s)
	}
	if u.QuotaErrorCode != "" {
		parts = append(parts, "quota: "+u.QuotaErrorCode)
	}
	return strings.Join(parts, " | ")
}

func formatRateLimitsText(rl *execution.ProviderRateLimits) string {
	if rl == nil {
		return ""
	}
	var parts []string
	formatWindow := func(label string, win *execution.RateLimitWindow) {
		if win == nil {
			return
		}
		var wp []string
		if win.UsedPercent != nil {
			wp = append(wp, fmt.Sprintf("%.1f%% used", *win.UsedPercent))
		}
		if win.WindowMinutes != nil && *win.WindowMinutes > 0 {
			wp = append(wp, fmt.Sprintf("%dm window", *win.WindowMinutes))
		}
		if win.ResetsAt != nil && *win.ResetsAt > 0 {
			wp = append(wp, "resets "+time.Unix(*win.ResetsAt, 0).UTC().Format(time.RFC3339))
		}
		if len(wp) > 0 {
			parts = append(parts, label+": "+strings.Join(wp, ", "))
		}
	}
	formatWindow("primary", rl.Primary)
	formatWindow("secondary", rl.Secondary)
	if rl.RateLimitReachedType != "" {
		parts = append(parts, "state: "+rl.RateLimitReachedType)
	}
	if rl.RemainingRequests != nil && rl.LimitRequests != nil {
		parts = append(parts, fmt.Sprintf("requests %d/%d remaining", *rl.RemainingRequests, *rl.LimitRequests))
	}
	if rl.RemainingTokens != nil && rl.LimitTokens != nil {
		parts = append(parts, fmt.Sprintf("tokens %s/%s remaining", formatIntWithCommas(*rl.RemainingTokens), formatIntWithCommas(*rl.LimitTokens)))
	}
	if rl.Credits != nil && rl.Credits.Balance != "" {
		parts = append(parts, "credits balance "+rl.Credits.Balance)
	}
	return strings.Join(parts, "; ")
}
