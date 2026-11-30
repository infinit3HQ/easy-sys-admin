package fleet

import (
	"context"
	"errors"
	"slices"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/hostops/proto"
	"github.com/nirajdilshan/easy-sys-admin/apps/esa/internal/store"
)

// Only propose packages supported by a current observation on this server.
func (s *Service) incidentPatchPackages(ctx context.Context, a Actor, row store.SecurityIncident) ([]string, error) {
	if row.State == "resolved" || (row.Kind != string(AlertSecurityUpdate) && row.Kind != "vuln") {
		return nil, nil
	}
	var state store.ServerState
	err := s.db.WithContext(ctx).Where("server_id = ?", row.ServerID).Take(&state).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if state.HostKeyMismatch || state.Status == string(StatusUnreachable) || UpdatesAreStale(state.UpdatesAt, s.now()) {
		return nil, nil
	}
	var pending proto.PendingUpdates
	if len(state.Updates) == 0 || state.Updates.Decode(&pending) != nil {
		return nil, nil
	}

	eligible := map[string]bool{}
	if row.Kind == string(AlertSecurityUpdate) {
		rules, err := s.rules(ctx, a.AccountID)
		if err != nil {
			return nil, err
		}
		rule := rules[AlertSecurityUpdate]
		var seen map[string]time.Time
		if !rule.Enabled || state.SecuritySeen.Decode(&seen) != nil {
			return nil, nil
		}
		for _, p := range pending.Packages {
			at := seen[p.Name]
			if p.Security && !at.IsZero() && s.now().Sub(at) >= time.Duration(rule.Threshold*float64(24*time.Hour)) {
				eligible[p.Name] = true
			}
		}
	} else {
		scan, err := s.scanForServer(ctx, row.AccountID, row.ServerID)
		if err != nil || scan.Stale {
			return nil, err
		}
		candidates := make(map[string]proto.PendingPackage, len(pending.Packages))
		for _, p := range pending.Packages {
			candidates[p.Name] = p
		}
		for _, m := range scan.Matches {
			if m.ID != row.Subject && !slices.Contains(m.Aliases, row.Subject) {
				continue
			}
			name := m.Package
			if m.PackageType == "rpm" {
				if m.Arch == "" {
					continue
				}
				name += "." + m.Arch
			}
			p, ok := candidates[name]
			if ok && availableHostFix(m, p) {
				eligible[p.Name] = true
			}
		}
	}
	var names []string
	for name := range eligible {
		if !slices.Contains(pending.Held, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// Compare Debian candidates with dpkg ordering. For RPM, only claim the
// exact scanner-listed fix. Unknown artifact types include older imports.
func availableHostFix(m VulnMatch, p proto.PendingPackage) bool {
	if m.ImageDigest != "" || m.ImageTag != "" || m.NotRunningKernel || m.ExceptedUntil != nil {
		return false
	}
	if m.FixState != "fixed" || m.Version == "" || p.From != m.Version || p.To == "" {
		return false
	}
	switch m.PackageType {
	case "deb":
		for _, fixed := range m.FixedIn {
			if fixed != "" && compareDebVersions(p.From, fixed) < 0 && compareDebVersions(p.To, fixed) >= 0 {
				return true
			}
		}
	case "rpm":
		return p.From != p.To && slices.Contains(m.FixedIn, p.To)
	}
	return false
}

// DraftIncidentPatchPlan freezes the packages the caller saw. The incident row
// serializes retries and links the plan in the same transaction as its audit.
func (s *Service) DraftIncidentPatchPlan(ctx context.Context, a Actor, id int64, packages []string, previous *int64) (PlanView, error) {
	if err := s.canPropose(a); err != nil {
		return PlanView{}, err
	}
	var notice store.SecurityIncident
	if err := s.scoped(ctx, a).Where("id = ?", id).Take(&notice).Error; err != nil {
		return PlanView{}, mapStore(err)
	}
	expected, err := s.incidentPatchPackages(ctx, a, notice)
	if err != nil {
		return PlanView{}, err
	}
	if len(expected) == 0 || !sameNames(packages, expected) {
		return PlanView{}, invalid("packages", "available fixes changed; refresh the notice")
	}
	mode := "security"
	if notice.Kind == "vuln" {
		mode = "all"
	}
	body, err := s.preparePlan(ctx, a, PlanBody{Kind: RunUpdate, ServerIDs: []int64{notice.ServerID}, UpdateMode: mode, Packages: expected})
	if err != nil {
		return PlanView{}, err
	}
	var plan PlanView
	err = s.store.InTx(ctx, func(q *store.Queries) error {
		var locked store.SecurityIncident
		tx := q.Raw()
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Where("account_id = ? AND id = ?", a.AccountID, id).Take(&locked).Error; err != nil {
			return mapStore(err)
		}
		if locked.State == "resolved" {
			return invalid("state", "the notice has resolved")
		}
		if locked.PatchPlanID != nil {
			var last store.FixPlan
			if err := tx.Where("account_id = ? AND id = ?", a.AccountID, *locked.PatchPlanID).Take(&last).Error; err != nil {
				return mapStore(err)
			}
			active := (last.Status == "submitted" || last.Status == "approved") && (last.ExpiresAt == nil || last.ExpiresAt.After(s.now()))
			if previous == nil || *previous != last.ID || active || last.Status == "executing" {
				var existing PlanBody
				if err := last.Body.Decode(&existing); err != nil {
					return err
				}
				plan = toPlan(last, existing)
				return nil
			}
		}
		var err error
		plan, err = s.insertPlan(ctx, q, a, body)
		if err != nil {
			return err
		}
		if err := tx.Model(&locked).Update("patch_plan_id", plan.ID).Error; err != nil {
			return err
		}
		s.audit(ctx, q, a, "incident.patch_plan", notice.Subject, map[string]any{"incident": id, "plan": plan.ID})
		return nil
	})
	return plan, err
}
