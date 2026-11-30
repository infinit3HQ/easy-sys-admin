package fleet

import (
	"context"
	"slices"
	"strings"
	"time"

	"gorm.io/gorm/clause"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// RunKind is the kind of maintenance a run does.
type RunKind string

const (
	RunMeasure RunKind = "measure"
	RunClean   RunKind = "clean"
	RunUpdate  RunKind = "update"
	RunReboot  RunKind = "reboot"
)

// Trigger records why a run started.
type Trigger string

const (
	TriggerSchedule Trigger = "schedule"
	TriggerManual   Trigger = "manual"
)

// RunOptions are the settings a run uses, copied from the group or the request.
type RunOptions struct {
	BuildCache       bool             `json:"buildCache,omitempty"`
	VSCode           bool             `json:"vscode,omitempty"`
	Journal          bool             `json:"journal,omitempty"`
	JournalSize      string           `json:"journalSize,omitempty"`
	UpdateMode       proto.UpdateMode `json:"updateMode,omitempty"`
	Hold             []string         `json:"hold,omitempty"`
	RebootIfRequired bool             `json:"rebootIfRequired,omitempty"`
	// BatchSize and MaxFailures shape update and reboot runs. 0 means 1.
	BatchSize   int `json:"batchSize,omitempty"`
	MaxFailures int `json:"maxFailures,omitempty"`
	// Checks are copied from the group when an update starts. Nil on a
	// request keeps the group's list.
	Checks []HealthCheck `json:"checks,omitempty"`
	// CanaryServerIDs run first. One failure there skips the other servers.
	CanaryServerIDs []int64 `json:"canaryServerIds,omitempty"`
	// ObserveSeconds is how long to repeat the checks on the canaries
	// before the other servers start. 0 runs the checks once.
	ObserveSeconds int `json:"observeSeconds,omitempty"`
	// Approved is set only by a plan: the packages a person approved. The
	// helper installs nothing else and stops if apt would add more. Nil
	// means no plan list; an empty list installs nothing.
	Approved *[]string `json:"approved,omitempty"`
	// WaitAfterCanaries pauses the run once the canaries and their watch
	// pass, until a person continues or stops it on the run page.
	WaitAfterCanaries bool `json:"waitAfterCanaries,omitempty"`
	// Override lets named blocking checks fail before the upgrade, with a
	// person's reason. Set only from a request by a person in the web app.
	Override *CheckOverride `json:"override,omitempty"`
}

// Limits on a group's rolling update settings.
const (
	maxBatchSize   = 50
	maxMaxFailures = 1000
)

// batching returns the batch size and failure limit, with 0 read as 1 so
// runs stored before these settings existed keep going one at a time.
func (o RunOptions) batching() (size, maxFailures int) {
	return max(o.BatchSize, 1), max(o.MaxFailures, 1)
}

// validBatching checks a batch size and failure limit, where 0 means 1.
func validBatching(size, maxFailures int) error {
	if size < 0 || size > maxBatchSize {
		return invalid("batchSize", "must be between 1 and %d", maxBatchSize)
	}
	if maxFailures < 0 || maxFailures > maxMaxFailures {
		return invalid("maxFailures", "must be between 1 and %d", maxMaxFailures)
	}
	return nil
}

// RunRequest starts a run on a group or on specific servers.
type RunRequest struct {
	Kind      RunKind
	GroupID   *int64
	ServerIDs []int64
	// Options overrides the group's settings. Nil uses the group's.
	Options *RunOptions
	// CanaryServerIDs run first on an update. One failure there skips the rest.
	CanaryServerIDs []int64
	// ObserveSeconds repeats the canary checks before the other servers start.
	ObserveSeconds int
	// WaitAfterCanaries pauses before the other servers until a person decides.
	WaitAfterCanaries bool
	// Override, from a person, lets named blocking checks fail before the upgrade.
	Override *CheckOverride
	// FromPlan is set only by ExecutePlan. A group that requires a plan
	// refuses every other start, scheduled runs included. With a GroupID,
	// ServerIDs then limits the run to the servers the plan pinned.
	FromPlan bool
}

// RunView is a run as the front doors show it.
type RunView struct {
	ID          int64
	Kind        RunKind
	Trigger     string
	Status      string
	GroupID     *int64
	GroupName   string
	Options     RunOptions
	StartedAt   time.Time
	FinishedAt  *time.Time
	Summary     string
	BytesFreed  int64
	RequestedBy *int64
	Servers     []RunServerView
	// Gate is set when the run waits for a person after its canaries.
	Gate *GateView
}

// RunServerView is one server's part of a run.
type RunServerView struct {
	ServerID   int64
	ServerName string
	Status     string
	Error      string
	BytesFreed int64
	Detail     store.JSON
	StartedAt  *time.Time
	FinishedAt *time.Time
}

// StartRun creates a run and executes it in the background.
func (s *Service) StartRun(ctx context.Context, a Actor, req RunRequest) (RunView, error) {
	run, err := s.prepareRun(ctx, a, req, nil)
	if err != nil {
		return RunView{}, err
	}
	s.background(func(ctx context.Context) { s.execute(s.netCtx(ctx), run.ID) })
	return s.GetRun(ctx, a, run.ID)
}

// prepareRun validates the run request and records it without dispatching work.
func (s *Service) prepareRun(ctx context.Context, a Actor, req RunRequest, q *store.Queries) (store.Run, error) {
	scope := ScopeActions
	// The role is checked per group below: the effective role on the
	// target group, or on every server's group, must be admin.
	if !a.hasScope(scope) {
		return store.Run{}, ErrForbidden
	}
	switch req.Kind {
	case RunMeasure, RunClean, RunUpdate, RunReboot:
	default:
		return store.Run{}, invalid("kind", "must be measure, clean, update, or reboot")
	}
	// MCP never reboots a server, directly or through an approved plan, even
	// when the account allows changes through MCP.
	if req.Kind == RunReboot && a.Source == SourceMCP {
		return store.Run{}, invalid("kind", "a reboot is not offered over MCP; use the web app or the CLI")
	}

	// Servers may be the actor's own or shared with operate access, but a
	// run's servers always belong to one owning account, which owns the run.
	var group *store.Group
	var servers []store.Server
	var ownerID int64
	rc := s.roles(a)
	if req.GroupID != nil {
		g, acc, _, err := s.loadVisibleGroup(ctx, a, *req.GroupID)
		if err != nil {
			return store.Run{}, err
		}
		if err := rc.canOperate(ctx, acc, &g.ID, RoleAdmin, scope); err != nil {
			return store.Run{}, err
		}
		group, ownerID = &g, g.AccountID
		if err := s.db.WithContext(ctx).Where("account_id = ? AND group_id = ?", g.AccountID, g.ID).Order("name").Find(&servers).Error; err != nil {
			return store.Run{}, err
		}
		if req.FromPlan && len(req.ServerIDs) > 0 {
			servers = onlyServers(servers, req.ServerIDs)
			if len(servers) != len(uniqueIDs(req.ServerIDs)) {
				return store.Run{}, invalid("serverIds", "the group's servers changed since the plan was approved")
			}
		}
	} else {
		if len(req.ServerIDs) == 0 {
			return store.Run{}, invalid("serverIds", "pick a group or at least one server")
		}
		if err := s.visibleServers(ctx, a).Where("servers.id IN ?", req.ServerIDs).Order("name").Find(&servers).Error; err != nil {
			return store.Run{}, err
		}
		if len(servers) != len(uniqueIDs(req.ServerIDs)) {
			return store.Run{}, ErrNotFound
		}
		ownerID = servers[0].AccountID
		for _, srv := range servers {
			if srv.AccountID != ownerID {
				return store.Run{}, invalid("serverIds", "pick servers of one team; a run cannot mix your servers with shared ones or servers of different teams")
			}
		}
		for _, srv := range servers {
			acc, err := s.serverAccess(ctx, a, srv)
			if err != nil {
				return store.Run{}, err
			}
			if err := rc.canOperate(ctx, acc, srv.GroupID, RoleAdmin, scope); err != nil {
				return store.Run{}, err
			}
		}
	}
	if len(servers) == 0 {
		return store.Run{}, invalid("groupId", "the group has no servers")
	}
	actions := runActions(req.Kind)
	if req.FromPlan && req.Kind == RunUpdate {
		actions = append(actions, proto.FeatureUpgradeAllow)
	}
	if gaps := helperGaps(actions, servers); len(gaps) > 0 {
		return store.Run{}, &ConflictError{Code: proto.CodeIncompatible, Message: "reinstall the helper on these servers first, or leave them out: " + joinComma(gaps)}
	}
	if (req.Kind == RunUpdate || req.Kind == RunClean || req.Kind == RunReboot) && !req.FromPlan && s.needsPlan(ctx, group, servers) {
		return store.Run{}, invalid("kind", "this group requires an approved plan")
	}

	opts := RunOptions{BuildCache: true, VSCode: true, JournalSize: "200M", UpdateMode: proto.UpdateSecurity, BatchSize: 1, MaxFailures: 1}
	if group != nil {
		opts = RunOptions{
			BuildCache: group.CleanBuildCache, VSCode: group.CleanVSCode, Journal: group.CleanJournal, JournalSize: group.JournalSize,
			UpdateMode: proto.UpdateMode(group.UpdateMode), RebootIfRequired: group.RebootIfRequired,
			BatchSize: group.UpdateBatchSize, MaxFailures: group.UpdateMaxFailures,
		}
		_ = group.HoldPackages.Decode(&opts.Hold)
		opts.Checks = storedChecks(group.HealthChecks)
	} else if req.Kind == RunUpdate {
		// A run by server ids keeps the checks of those servers' group.
		checks, err := s.serverGroupChecks(ctx, servers)
		if err != nil {
			return store.Run{}, err
		}
		opts.Checks = checks
	}
	if req.Options != nil {
		// An override replaces the settings, except that a batch size,
		// failure limit, or check list left out keeps the group's.
		batch, maxFailures := opts.BatchSize, opts.MaxFailures
		checks := opts.Checks
		opts = *req.Options
		if opts.JournalSize == "" {
			opts.JournalSize = "200M"
		}
		if opts.UpdateMode == "" {
			opts.UpdateMode = proto.UpdateSecurity
		}
		if opts.BatchSize == 0 {
			opts.BatchSize = batch
		}
		if opts.MaxFailures == 0 {
			opts.MaxFailures = maxFailures
		}
		if opts.Checks == nil {
			opts.Checks = checks
		} else if req.Kind == RunUpdate {
			// Only updates run checks; other kinds drop them below.
			norm, err := validChecks(opts.Checks)
			if err != nil {
				return store.Run{}, err
			}
			opts.Checks = norm
			if !keepsBlockingChecks(checks, opts.Checks) {
				// Options add checks. Dropping or changing a blocking one is
				// an override, which a person makes with a reason.
				return store.Run{}, invalid("options", "a run keeps the group's blocking checks as they are; override one with a reason in the web app")
			}
		}
	}
	if !req.FromPlan || req.Kind != RunUpdate {
		opts.Approved = nil
	}
	if req.FromPlan && group != nil {
		var held []string
		_ = group.HoldPackages.Decode(&held)
		opts.Hold = unionNames(held, opts.Hold)
	}
	if err := validBatching(opts.BatchSize, opts.MaxFailures); err != nil {
		return store.Run{}, err
	}
	opts.BatchSize, opts.MaxFailures = opts.batching()
	if req.Kind != RunUpdate && req.Kind != RunReboot {
		opts.BatchSize, opts.MaxFailures = 0, 0
	}
	if req.Kind == RunClean && !opts.BuildCache && !opts.VSCode && !opts.Journal {
		return store.Run{}, invalid("options", "turn on at least one cleanup")
	}
	if !validJournalSize(opts.JournalSize) {
		return store.Run{}, invalid("journalSize", "use a size like 200M or 1G")
	}
	if opts.UpdateMode != proto.UpdateSecurity && opts.UpdateMode != proto.UpdateAll {
		return store.Run{}, invalid("updateMode", "must be security or all")
	}
	opts.Hold = cleanList(opts.Hold)
	for _, p := range opts.Hold {
		if !pkgNameRe.MatchString(p) {
			return store.Run{}, invalid("hold", "%q is not a valid package name", p)
		}
	}
	if req.Kind == RunUpdate {
		checks, err := validChecks(opts.Checks)
		if err != nil {
			return store.Run{}, err
		}
		opts.Checks = checks
		if len(req.CanaryServerIDs) > 0 {
			opts.CanaryServerIDs = req.CanaryServerIDs
		}
		if err := validCanaries(opts.CanaryServerIDs, servers); err != nil {
			return store.Run{}, err
		}
		if req.ObserveSeconds > 0 {
			opts.ObserveSeconds = req.ObserveSeconds
		}
		if opts.ObserveSeconds < 0 || opts.ObserveSeconds > 600 {
			return store.Run{}, invalid("observeSeconds", "must be from 0 to 600")
		}
		if opts.ObserveSeconds > 0 && len(opts.CanaryServerIDs) == 0 {
			return store.Run{}, invalid("observeSeconds", "pick a canary to watch")
		}
		if opts.ObserveSeconds > 0 && len(opts.Checks) == 0 {
			return store.Run{}, invalid("observeSeconds", "add a check to watch")
		}
		if req.WaitAfterCanaries {
			opts.WaitAfterCanaries = true
		}
		if opts.WaitAfterCanaries && len(opts.CanaryServerIDs) == 0 {
			return store.Run{}, invalid("waitAfterCanaries", "pick a canary to wait after")
		}
		opts.Override = nil
		if req.Override != nil {
			ov, err := validOverride(a, *req.Override, opts.Checks)
			if err != nil {
				return store.Run{}, err
			}
			opts.Override = &ov
		}
	} else {
		opts.Checks, opts.CanaryServerIDs, opts.WaitAfterCanaries, opts.Override = nil, nil, false, nil
		opts.ObserveSeconds = 0
	}

	trigger := TriggerManual
	if a.Source == SourceSystem {
		trigger = TriggerSchedule
	}
	if q != nil {
		return s.recordRun(ctx, q, a, ownerID, req.Kind, string(trigger), group, servers, opts, "running")
	}
	return s.createRun(ctx, a, ownerID, req.Kind, string(trigger), group, servers, opts, "running")
}

// createRun records a run owned by ownerID, the account that owns servers.
// RequestedBy is the actor. When the actor works through a share, the audit
// entry goes to the owner with via_account_id and a copy stays with the actor.
func (s *Service) createRun(ctx context.Context, a Actor, ownerID int64, kind RunKind, trigger string, group *store.Group, servers []store.Server, opts RunOptions, status string) (store.Run, error) {
	var run store.Run
	err := s.store.InTx(ctx, func(q *store.Queries) error {
		var err error
		run, err = s.recordRun(ctx, q, a, ownerID, kind, trigger, group, servers, opts, status)
		return err
	})
	return run, err
}

func (s *Service) recordRun(ctx context.Context, q *store.Queries, a Actor, ownerID int64, kind RunKind, trigger string, group *store.Group, servers []store.Server, opts RunOptions, status string) (store.Run, error) {
	run := store.Run{
		AccountID: ownerID, Kind: string(kind), Trigger: trigger, Status: status,
		Options: store.MustJSON(opts), RequestedBy: store.OptionalID(a.UserID), StartedAt: s.now(),
	}
	if group != nil {
		run.GroupID = &group.ID
	}
	if a.Source == SourceAPI || a.Source == SourceMCP {
		run.Trigger = string(a.Source)
	}
	tx := q.Raw()
	if err := tx.Omit(clause.Associations).Create(&run).Error; err != nil {
		return store.Run{}, err
	}
	for _, srv := range servers {
		rs := store.RunServer{RunID: run.ID, ServerID: srv.ID, Status: "queued", Detail: store.JSON("{}")}
		if status != "running" {
			rs.Status = "skipped"
		}
		if err := tx.Omit(clause.Associations).Create(&rs).Error; err != nil {
			return store.Run{}, err
		}
	}
	target := "servers"
	if group != nil {
		target = group.Name
	}
	detail := map[string]any{"run_id": run.ID, "kind": kind, "servers": len(servers)}
	if opts.Override != nil {
		detail["override_checks"], detail["override_reason"] = opts.Override.Checks, opts.Override.Reason
	}
	s.auditOn(ctx, q, a, ownerID, "run.start", target, detail)

	return run, nil
}

// RunFilter narrows ListRuns.
type RunFilter struct {
	GroupID  *int64
	ServerID *int64
	Kind     string
	Status   string
	Limit    int
}

// ListRuns returns the newest runs first: the account's own runs and runs
// that touch servers shared with it.
func (s *Service) ListRuns(ctx context.Context, a Actor, f RunFilter) ([]RunView, error) {
	if err := a.can(RoleViewer, ScopeRead); err != nil {
		return nil, err
	}
	q := s.visibleRuns(ctx, a).Preload("Group").Preload("Servers").Preload("Servers.Server").Order("started_at DESC, id DESC")
	if f.GroupID != nil {
		// Another account's group counts only when it is shared with the
		// actor, so the filter cannot confirm private groups.
		q = q.Where("runs.group_id = ? AND (runs.account_id = ? OR runs.group_id IN ("+sharedGroupIDsSQL+"))", *f.GroupID, a.AccountID, a.AccountID)
	}
	if f.ServerID != nil {
		// Only a server the actor can see matches, so the filter cannot
		// confirm private servers of the owner.
		q = q.Where("runs.id IN (?)", s.db.Model(&store.RunServer{}).Select("run_id").
			Where("server_id = ? AND (server_id IN (SELECT id FROM servers WHERE account_id = ?) OR server_id IN ("+sharedServerIDsSQL+"))",
				*f.ServerID, a.AccountID, a.AccountID))
	}
	if f.Kind != "" {
		q = q.Where("kind = ?", f.Kind)
	}
	if f.Status != "" {
		q = q.Where("status = ?", f.Status)
	}
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	var runs []store.Run
	if err := q.Limit(f.Limit).Find(&runs).Error; err != nil {
		return nil, err
	}
	if err := s.hideUnsharedRunServers(ctx, a, runs); err != nil {
		return nil, err
	}
	out := make([]RunView, 0, len(runs))
	for _, r := range runs {
		out = append(out, toRunView(r))
	}
	return out, nil
}

// GetRun returns one run with every server's result.
func (s *Service) GetRun(ctx context.Context, a Actor, id int64) (RunView, error) {
	if err := a.can(RoleViewer, ScopeRead); err != nil && !(a.Role.AtLeast(RoleViewer) && a.hasScope(ScopeActions)) {
		return RunView{}, ErrForbidden
	}
	var r store.Run
	err := s.visibleRuns(ctx, a).Preload("Group").Preload("Servers", func(db *gormDB) *gormDB { return db.Order("id") }).
		Preload("Servers.Server").Where("runs.id = ?", id).Take(&r).Error
	if err != nil {
		return RunView{}, mapStore(err)
	}
	runs := []store.Run{r}
	if err := s.hideUnsharedRunServers(ctx, a, runs); err != nil {
		return RunView{}, err
	}
	v := toRunView(runs[0])
	if v.Gate != nil && r.GateBy != nil {
		v.Gate.By = "a member of the owning space"
		if r.AccountID == a.AccountID {
			if names, err := s.userNames(ctx, []int64{*r.GateBy}); err == nil && names[*r.GateBy] != "" {
				v.Gate.By = names[*r.GateBy]
			}
		}
	}
	return v, nil
}

// hideUnsharedRunServers drops, from runs of other accounts, the servers
// that are not shared with the actor, so a receiving team never sees the
// owner's other servers. The group is hidden unless it is shared with the
// actor, and a finished run's summary counts only the servers kept.
func (s *Service) hideUnsharedRunServers(ctx context.Context, a Actor, runs []store.Run) error {
	var shared map[int64]bool
	var groups map[int64]store.GroupShare
	for i := range runs {
		if runs[i].AccountID == a.AccountID {
			continue
		}
		if shared == nil {
			var err error
			if shared, err = s.sharedServerIDs(ctx, a.AccountID); err != nil {
				return err
			}
			if groups, err = s.receivedShares(ctx, a.AccountID); err != nil {
				return err
			}
		}
		// Rebuild the summary only when the runner wrote it (other summaries,
		// like a missed schedule, name no servers).
		_, _, _, fullSummary := runTally(RunKind(runs[i].Kind), runs[i].Servers)
		total := len(runs[i].Servers)
		kept := runs[i].Servers[:0]
		for _, rs := range runs[i].Servers {
			if shared[rs.ServerID] {
				kept = append(kept, rs)
			}
		}
		if len(kept) < total {
			// Stop messages name the server that failed, which may be one
			// this team cannot see.
			for j := range kept {
				if strings.HasPrefix(kept[j].Error, "stopped after") {
					kept[j].Error = "stopped after another server in this run failed"
				}
			}
		}
		runs[i].Servers = kept
		// The owning team's people, notes and other servers stay theirs.
		runs[i].RequestedBy, runs[i].GateNote = nil, ""
		runs[i].Options = receiverOptions(runs[i].Options, shared)
		if g := runs[i].GroupID; g != nil {
			if _, ok := groups[*g]; !ok {
				runs[i].GroupID, runs[i].Group = nil, nil
			}
		}
		if runs[i].Summary == fullSummary {
			_, _, _, runs[i].Summary = runTally(RunKind(runs[i].Kind), kept)
		}
	}
	return nil
}

func toRunView(r store.Run) RunView {
	v := RunView{
		ID: r.ID, Kind: RunKind(r.Kind), Trigger: r.Trigger, Status: r.Status, GroupID: r.GroupID,
		StartedAt: r.StartedAt, FinishedAt: r.FinishedAt, Summary: r.Summary, RequestedBy: r.RequestedBy,
		Servers: []RunServerView{},
	}
	_ = r.Options.Decode(&v.Options)
	if r.GateState != "" {
		v.Gate = &GateView{State: r.GateState, At: r.GateAt, Note: r.GateNote}
	}
	if r.Group != nil {
		v.GroupName = r.Group.Name
	}
	for _, rs := range r.Servers {
		v.BytesFreed += rs.BytesFreed
		v.Servers = append(v.Servers, RunServerView{
			ServerID: rs.ServerID, ServerName: rs.Server.Name, Status: rs.Status, Error: rs.Error,
			BytesFreed: rs.BytesFreed, Detail: rs.Detail, StartedAt: rs.StartedAt, FinishedAt: rs.FinishedAt,
		})
	}
	return v
}

func uniqueIDs(ids []int64) []int64 {
	seen := map[int64]bool{}
	var out []int64
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// onlyServers keeps the servers whose id is in ids, in their order.
func onlyServers(servers []store.Server, ids []int64) []store.Server {
	var out []store.Server
	for _, srv := range servers {
		if slices.Contains(ids, srv.ID) {
			out = append(out, srv)
		}
	}
	return out
}

// unionNames keeps every name from either list. A plan cannot drop a hold
// the group already has.
func unionNames(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, name := range append(append([]string{}, a...), b...) {
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// validOverride checks an override: a person in the web app, a reason,
// and only blocking checks this run has.
func validOverride(a Actor, in CheckOverride, checks []HealthCheck) (CheckOverride, error) {
	if !a.isPerson() {
		return CheckOverride{}, invalid("override", "only a person signed in to the web app can override a check")
	}
	reason := strings.TrimSpace(in.Reason)
	if reason == "" || len([]rune(reason)) > 200 {
		return CheckOverride{}, invalid("override", "say why, in at most 200 characters")
	}
	names := cleanList(in.Checks)
	if len(names) == 0 {
		return CheckOverride{}, invalid("override", "name the checks to override")
	}
	for _, n := range names {
		ok := false
		for _, c := range checks {
			if c.Name == n && c.Blocking {
				ok = true
			}
		}
		if !ok {
			return CheckOverride{}, invalid("override", "%q is not a blocking check of this run", n)
		}
	}
	return CheckOverride{Checks: names, Reason: reason, By: a.UserID}, nil
}

// receiverOptions is a run's options as another team may see them: canaries
// only among the servers shared with it, and no user ids.
func receiverOptions(raw store.JSON, shared map[int64]bool) store.JSON {
	var o RunOptions
	if err := raw.Decode(&o); err != nil {
		return store.JSON("{}")
	}
	var canaries []int64
	for _, id := range o.CanaryServerIDs {
		if shared[id] {
			canaries = append(canaries, id)
		}
	}
	o.CanaryServerIDs = canaries
	if o.Override != nil {
		kept := *o.Override
		kept.By, kept.Reason = 0, "" // a person on the owning team wrote it
		o.Override = &kept
	}
	return store.MustJSON(o)
}

// serverGroupChecks returns the health checks for an update run started by
// server ids. Servers of a group with blocking checks run with that group's
// checks, and only with servers of the same group: one group's checks may not
// fit another group's servers, and dropping them would skip a blocking check.
func (s *Service) serverGroupChecks(ctx context.Context, servers []store.Server) ([]HealthCheck, error) {
	groups := map[int64]bool{}
	ungrouped := false
	for _, srv := range servers {
		if srv.GroupID == nil {
			ungrouped = true
			continue
		}
		groups[*srv.GroupID] = true
	}
	var withBlocking []store.Group
	for id := range groups {
		var g store.Group
		if err := s.db.WithContext(ctx).Where("id = ?", id).Take(&g).Error; err != nil {
			return nil, mapStore(err)
		}
		for _, c := range storedChecks(g.HealthChecks) {
			if c.Blocking {
				withBlocking = append(withBlocking, g)
				break
			}
		}
	}
	if len(withBlocking) == 0 {
		return nil, nil
	}
	if len(groups) > 1 || ungrouped {
		return nil, invalid("serverIds", "servers in a group with blocking health checks run only with that group's servers; start one run per group")
	}
	return storedChecks(withBlocking[0].HealthChecks), nil
}
