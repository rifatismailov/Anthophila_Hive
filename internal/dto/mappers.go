package dto

import (
	"github.com/rifatismailov/Anthophila_Hive/internal/auth"
	"github.com/rifatismailov/Anthophila_Hive/internal/docscan/orglists"
	"github.com/rifatismailov/Anthophila_Hive/internal/hive"
	"github.com/rifatismailov/Anthophila_Hive/internal/secrets"
	"github.com/rifatismailov/Anthophila_Hive/internal/store"
	"github.com/rifatismailov/Anthophila_Hive/internal/workspace"
)

// ToUserView — користувач для шаблону.
func ToUserView(u auth.User) UserView {
	return UserView{Name: u.Name, Role: u.Role.String(), TOTP: u.TOTP, Disabled: u.Disabled, LastLogin: u.LastLogin}
}

// ToSession — сесія запиту.
func ToSession(s *auth.Session) *Session {
	if s == nil || s.User == nil {
		return nil
	}
	return &Session{User: ToUserView(*s.User), Role: s.User.Role, CSRF: s.CSRF}
}

// ToWorkspaceView — простір для шаблону.
func ToWorkspaceView(w *workspace.WS) *WorkspaceView {
	if w == nil {
		return nil
	}
	c := w.Cfg
	v := &WorkspaceView{Name: c.Name, Visibility: c.Visibility, VersionFloor: c.VersionFloor, FourEyes: c.FourEyes, Warnings: w.Warnings,
		Auto: ToAutoView(c.Auto), RulesKey: KeyView{Public: c.RulesKey.Public, Secret: c.RulesKey.Secret},
		ListsKey: KeyView{Public: c.ListsKey.Public, Secret: c.ListsKey.Secret}}
	v.Targets = ToTargetViews(c.Targets)
	return v
}

// ToAutoView — автоматика простору.
func ToAutoView(a workspace.AutoConfig) AutoView {
	return AutoView{Enabled: a.Enabled, Schedule: a.Schedule, CleanSet: a.CleanSet, CleanRepo: a.CleanRepo, CleanToken: a.CleanToken,
		MaxRuleChange: a.MaxRuleChange, At: a.At(), Limit: a.Limit()}
}

// ToTargetView — ціль публікації.
func ToTargetView(t workspace.Target) TargetView {
	return TargetView{ID: t.ID, Kind: t.Kind, Path: t.Path, Repo: t.Repo, Branch: t.Branch, Token: t.Token, PCsURL: t.PCsURL,
		Public: t.Public, ListsPublic: t.ListsPublic, AutoAck: t.AutoAck, Editions: t.Editions, Forge: t.Forge, Project: t.Project}
}

// ToTargetViews — цілі.
func ToTargetViews(ts []workspace.Target) []TargetView {
	out := make([]TargetView, 0, len(ts))
	for _, t := range ts {
		out = append(out, ToTargetView(t))
	}
	return out
}

// ToTargetViewPtr — ціль або nil.
func ToTargetViewPtr(t *workspace.Target) *TargetView {
	if t == nil {
		return nil
	}
	v := ToTargetView(*t)
	return &v
}

// ToReleaseView — реліз.
func ToReleaseView(r store.Release) ReleaseView {
	return ReleaseView{Version: r.Version, Status: r.Status, Result: r.Result, Created: r.Created, BuiltBy: r.BuiltBy, WSCommit: r.WSCommit,
		Files: r.Files, KeyID: r.KeyID, PkgSHA: r.PkgSHA, Dir: r.Dir}
}

// ToReleaseViews — релізи.
func ToReleaseViews(rs []store.Release) []ReleaseView {
	out := make([]ReleaseView, 0, len(rs))
	for _, r := range rs {
		out = append(out, ToReleaseView(r))
	}
	return out
}

// ToPublicationViews — публікації.
func ToPublicationViews(ps []store.Publication) []PublicationView {
	out := make([]PublicationView, 0, len(ps))
	for _, p := range ps {
		out = append(out, PublicationView{At: p.At, What: p.What, Version: p.Version, Target: p.Target, By: p.By, Result: p.Result})
	}
	return out
}

// ToAuditViews — журнал дій.
func ToAuditViews(es []store.AuditEntry) []AuditView {
	out := make([]AuditView, 0, len(es))
	for _, e := range es {
		out = append(out, AuditView{At: e.At, Who: e.Who, Action: e.Action, Detail: e.Detail})
	}
	return out
}

// ToApprovalViews — схвалення.
func ToApprovalViews(as []store.Approval) []ApprovalView {
	out := make([]ApprovalView, 0, len(as))
	for _, a := range as {
		out = append(out, ApprovalView{By: a.By, Note: a.Note, At: a.At})
	}
	return out
}

// ToCycleView — останній цикл (nil — циклу ще не було).
func ToCycleView(c *hive.Cycle) *CycleView {
	if c == nil {
		return nil
	}
	v := &CycleView{Version: c.Version, By: c.By, Outcome: c.Outcome, Reason: c.Reason, Started: c.Started, Finished: c.Finished,
		Pending: c.Pending, Added: c.Added, Removed: c.Removed, AddedNames: c.AddedNames, RemovedNames: c.RemovedNames, Clean: c.Clean,
		Published: c.Published}
	for _, s := range c.Steps {
		v.Steps = append(v.Steps, CycleStepView{Name: s.Name, Status: s.Status, Detail: s.Detail})
	}
	for _, r := range c.Regressions {
		v.Regressions = append(v.Regressions, RegressionView{Path: r.Path, SHA256: r.SHA256, Was: r.Was, Now: r.Now, Reasons: r.Reasons})
	}
	return v
}

// ToSourceViews — джерела генератора.
func ToSourceViews(ss []hive.SourceInfo) []SourceView {
	out := make([]SourceView, 0, len(ss))
	for _, s := range ss {
		out = append(out, SourceView{Name: s.Name, Pin: s.Pin, SHA256: s.SHA256, URL: s.URL, Files: s.Files, OutDirs: s.OutDirs})
	}
	return out
}

// ToTestView — тестовий документ.
func ToTestView(t workspace.TestCase) TestView {
	return TestView{Expect: t.Expect, Name: t.Name, Blob: t.Blob, Added: t.Added, By: t.By}
}

// ToCriticalSourceView — репозиторій критичних правил (nil — немає).
func ToCriticalSourceView(c *workspace.CriticalSource) *CriticalSourceView {
	if c == nil {
		return nil
	}
	return &CriticalSourceView{URL: c.URL, Ref: c.Ref, Token: c.Token}
}

// ToListEntryView — виняток.
func ToListEntryView(e orglists.Entry) ListEntryView {
	return ListEntryView{SHA256: e.SHA256, Comment: e.Comment, Added: e.Added, By: e.By}
}

// ToSecretViews — записи сховища ключів.
func ToSecretViews(es []secrets.Entry) []SecretView {
	out := make([]SecretView, 0, len(es))
	for _, e := range es {
		out = append(out, SecretView{Name: e.Name, Kind: e.Kind, Public: e.Public, Note: e.Note, Created: e.Created, By: e.By, Auto: e.Auto})
	}
	return out
}
