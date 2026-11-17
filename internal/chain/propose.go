package chain

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/btw02/localgit/internal/gitx"
	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/policy"
)

// Propose creates a candidate from rev, a branch or commit that already
// contains the tip: a new commit with parents [tip, rev] and exactly rev's
// tree, stored as refs/localgit/candidates/<oid>. It returns the candidate.
func (r *Repo) Propose(rev, message string) (string, error) {
	if strings.TrimSpace(message) == "" {
		return "", errors.New("propose: the message is empty")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	tip, err := r.Tip()
	if err != nil {
		return "", err
	}
	if tip == "" {
		return "", errors.New("propose: no tip yet; reconcile with a peer first")
	}
	head, err := r.resolveCommit(rev)
	if err != nil {
		return "", fmt.Errorf("propose: %w", err)
	}
	v, err := r.newView()
	if err != nil {
		return "", err
	}
	defer v.close()
	tp := v.policyAt(tip)
	if tp.err != nil {
		return "", fmt.Errorf("propose: the policy at the tip is invalid (run verify): %w", tp.err)
	}
	branch := tp.pol.Branch
	if head == tip {
		return "", fmt.Errorf("propose: %s is the tip of %s already; there is nothing to propose", rev, branch)
	}
	contains, err := r.isAncestor(tip, head)
	if err != nil {
		return "", fmt.Errorf("propose: %w", err)
	}
	if !contains {
		return "", fmt.Errorf("propose: %s does not contain the tip of %s (%s); merge or rebase onto %s first", rev, branch, short(tip), branch)
	}
	c, err := v.commit(head)
	if err != nil {
		return "", fmt.Errorf("propose: %w", err)
	}
	if res := v.policyAt(head); res.err != nil {
		return "", fmt.Errorf("propose: %s cannot be accepted: %w", rev, res.err)
	}
	if !strings.HasSuffix(message, "\n") {
		message += "\n"
	}
	x, err := r.git.RunUser([]byte(message), "commit-tree", c.tree, "-p", tip, "-p", head)
	if err != nil {
		return "", fmt.Errorf("propose: %w", err)
	}
	if !gitx.IsOID(x) {
		return "", fmt.Errorf("propose: git commit-tree printed %q", x)
	}
	err = r.git.UpdateRefs("localgit propose", []gitx.RefOp{
		{Ref: mainRef, Old: tip, Verify: true},
		{Ref: candidateRef(x), New: x},
	})
	if err != nil {
		return "", fmt.Errorf("propose: %s moved meanwhile, try again: %w", mainRef, err)
	}
	return x, nil
}

// Approve signs an approval of an open candidate (a full id or a unique
// prefix of one) with id's key and then reconciles.
func (r *Repo) Approve(id *identity.Identity, candidate string) (*Report, error) {
	if id == nil || id.Signer == nil {
		return nil, errors.New("approve: no identity")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.writeApproval(id, candidate); err != nil {
		return nil, err
	}
	return r.reconcile(nil)
}

func (r *Repo) writeApproval(id *identity.Identity, candidate string) error {
	tip, err := r.Tip()
	if err != nil {
		return err
	}
	if tip == "" {
		return errors.New("approve: no tip yet; reconcile with a peer first")
	}
	v, err := r.newView()
	if err != nil {
		return err
	}
	defer v.close()
	refs, err := r.loadRefs(nil)
	if err != nil {
		return err
	}
	x, err := matchCandidate(r.openCandidates(v, refs, tip), candidate, tip)
	if err != nil {
		return fmt.Errorf("approve: %w", err)
	}
	tp := v.policyAt(tip)
	if tp.err != nil {
		return fmt.Errorf("approve: the policy at the tip is invalid (run verify): %w", tp.err)
	}
	fp := id.Fingerprint()
	if !groupFingerprints(tp.pol.Admins)[fp] && !groupFingerprints(tp.pol.Maintainers)[fp] {
		return fmt.Errorf("approve: key %s is neither an admin nor a maintainer in the policy at the tip", short(fp))
	}
	if res := v.policyAt(x); res.err != nil {
		return fmt.Errorf("approve: candidate %s can never be accepted: %w", short(x), res.err)
	}
	old := gitx.ZeroOID
	if l, ok := refs.local[localKey(kindApproval, x+"/"+fp)]; ok {
		if v.checkApproval(l) == nil {
			return nil // approved already
		}
		old = l.target
	}
	tagger, err := r.git.RunUser(nil, "var", "GIT_COMMITTER_IDENT")
	if err != nil {
		return fmt.Errorf("approve: %w", err)
	}
	obj, err := identity.SignTag(id.Signer, identity.ApprovalPayload(x, r.genesis, tagger, fp))
	if err != nil {
		return fmt.Errorf("approve: %w", err)
	}
	tag, err := r.git.RunInput(obj, "mktag")
	if err != nil {
		return fmt.Errorf("approve: store the approval tag: %w", err)
	}
	if !gitx.IsOID(tag) {
		return fmt.Errorf("approve: git mktag printed %q", tag)
	}
	if err := v.checkApproval(ref{commit: x, fp: fp, target: tag}); err != nil {
		return fmt.Errorf("approve: the new approval does not verify: %w", err)
	}
	err = r.git.UpdateRefs("localgit approve", []gitx.RefOp{
		{Ref: mainRef, Old: tip, Verify: true},
		{Ref: approvalRef(x, fp), New: tag, Old: old},
	})
	if err != nil {
		return fmt.Errorf("approve: %s moved meanwhile, check the candidates again: %w", mainRef, err)
	}
	return nil
}

// openCandidates returns, sorted, the commits named by local candidate or
// approval refs whose first parent is tip.
func (r *Repo) openCandidates(v *view, refs *refSet, tip string) []string {
	seen := map[string]bool{}
	var out []string
	consider := func(c string) {
		if seen[c] {
			return
		}
		seen[c] = true
		if info, err := v.commit(c); err == nil && info.firstParent() == tip {
			out = append(out, c)
		}
	}
	for c := range refs.candidates {
		consider(c)
	}
	for c := range refs.approvals {
		consider(c)
	}
	sort.Strings(out)
	return out
}

func matchCandidate(open []string, s, tip string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) < 4 || len(s) > 40 || !isHex(s) {
		return "", fmt.Errorf("%q is not a commit id or a prefix of at least 4 hex digits", s)
	}
	var m []string
	for _, o := range open {
		if strings.HasPrefix(o, s) {
			m = append(m, o)
		}
	}
	switch len(m) {
	case 0:
		return "", fmt.Errorf("%s is not an open candidate (a proposal on top of the tip %s)", s, short(tip))
	case 1:
		return m[0], nil
	}
	return "", fmt.Errorf("%s is ambiguous; it matches %s", s, shortList(m))
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Candidate is an open proposal: a commit whose first parent is the tip.
type Candidate struct {
	Commit        string
	Subject       string       // first line of the commit message, made safe to print
	Approvers     []string     // names from the policy at the tip; unknown keys as "unknown key <fp>"
	Class         policy.Class // what the valid approvals reach so far
	PolicyChanged bool         // the candidate changes the policy file (needs admins)
	Missing       string       // what is still needed, in words; "" when Class suffices
}

// Candidates lists the open candidates known locally.
func (r *Repo) Candidates() ([]Candidate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	tip, err := r.Tip()
	if err != nil {
		return nil, err
	}
	if tip == "" {
		return nil, errors.New("no tip yet; reconcile with a peer first")
	}
	v, err := r.newView()
	if err != nil {
		return nil, err
	}
	defer v.close()
	refs, err := r.loadRefs(nil)
	if err != nil {
		return nil, err
	}
	tp := v.policyAt(tip)
	if tp.err != nil {
		return nil, fmt.Errorf("the policy at the tip is invalid (run verify): %w", tp.err)
	}
	var out []Candidate
	for _, x := range r.openCandidates(v, refs, tip) {
		c, _ := v.commit(x)
		s := v.evalStep(tip, x, refs.approvals[x])
		cand := Candidate{Commit: x, Subject: clean(c.subject, 200), Class: s.class}
		if px := v.policyAt(x); px.err == nil {
			cand.PolicyChanged = px.blob != tp.blob
		}
		// Every valid approval is listed, also those that cannot count.
		for _, fp := range v.validSigners(refs.approvals[x], nil) {
			name := tp.pol.NameOf(fp)
			if name == "" {
				name = "unknown key " + short(fp)
			}
			cand.Approvers = append(cand.Approvers, name)
		}
		cand.Missing = missing(tp.pol, s, cand.PolicyChanged)
		out = append(out, cand)
	}
	if v.fatal != nil {
		return nil, v.fatal
	}
	return out, nil
}

func missing(p *policy.Policy, s step, changed bool) string {
	if s.err != nil {
		return "cannot be accepted: " + s.err.Error()
	}
	if s.class != policy.ClassNone {
		return ""
	}
	signed := map[string]bool{}
	for _, fp := range s.signers {
		signed[fp] = true
	}
	need := func(g policy.Group) int {
		n := g.Threshold
		for fp := range groupFingerprints(g) {
			if signed[fp] {
				n--
			}
		}
		return max(n, 0)
	}
	admins := need(p.Admins)
	switch {
	case changed:
		return fmt.Sprintf("changes the policy, so it needs %d more admin approval(s)", admins)
	case len(p.Maintainers.Members) == 0:
		return fmt.Sprintf("needs %d more admin approval(s)", admins)
	}
	return fmt.Sprintf("needs %d more maintainer approval(s) or %d more admin approval(s)", need(p.Maintainers), admins)
}

func groupFingerprints(g policy.Group) map[string]bool {
	set := map[string]bool{}
	for _, m := range g.Members {
		if pub, err := identity.ParseAuthorizedKey(m.Key); err == nil {
			set[identity.Fingerprint(pub)] = true
		}
	}
	return set
}
