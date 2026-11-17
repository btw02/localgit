package chain

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/btw02/localgit/internal/gitx"
	"github.com/btw02/localgit/internal/policy"
)

// maxAttempts bounds how often Reconcile starts over after another process
// changed refs/localgit/ between our read and our compare-and-swap write.
const maxAttempts = 8

// beforeRefWrite lets tests change refs between a reconcile's reads and its
// compare-and-swap write.
var beforeRefWrite func()

// step is the verdict on commit as a step from a parent P.
type step struct {
	commit  string
	class   policy.Class
	signers []string // distinct fingerprints with a valid approval of commit
	err     error    // set when commit can never be a step from P
}

// evalStep applies the step rules: commit's first parent is exactly p, commit
// carries a valid policy, and its valid approvals reach a class under the
// policy at p (never the one at commit).
func (v *view) evalStep(p, commit string, approvals []ref) step {
	s := step{commit: commit}
	c, err := v.commit(commit)
	if err != nil {
		s.err = err
		return s
	}
	if c.firstParent() != p {
		s.err = fmt.Errorf("its first parent is not %s", short(p))
		return s
	}
	pp := v.policyAt(p)
	if pp.err != nil {
		s.err = fmt.Errorf("the policy at its parent %s is invalid: %w", short(p), pp.err)
		return s
	}
	px := v.policyAt(commit)
	if px.err != nil {
		s.err = fmt.Errorf("invalid policy: %w", px.err)
		return s
	}
	s.signers = v.validSigners(approvals, v.approvers(pp.pol))
	s.class = pp.pol.Authorise(s.signers, px.blob != pp.blob)
	return s
}

type conflictError struct{ err error }

func (e *conflictError) Error() string { return e.err.Error() }

// Reconcile applies the chain rules to the local refs plus the given staging
// namespaces (each "refs/lg-staging/<name>", mirroring refs/localgit/): it
// moves the tip, stores the refs that justify it, deletes stale ones and
// fast-forwards the user's branch. Staging refs are untrusted; whatever is
// wrong with them is reported, never fatal. The caller deletes staging.
func (r *Repo) Reconcile(staging ...string) (*Report, error) {
	for _, p := range staging {
		if !validStagingPrefix(p) {
			return nil, fmt.Errorf("reconcile: invalid staging prefix %q (want %s<name>)", p, stagingRoot)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reconcile(staging)
}

func (r *Repo) reconcile(staging []string) (*Report, error) {
	var last error
	for i := 0; i < maxAttempts; i++ {
		rep, err := r.reconcileOnce(staging)
		var c *conflictError
		if !errors.As(err, &c) {
			return rep, err
		}
		last = c.err
	}
	return nil, fmt.Errorf("reconcile: refs kept changing, gave up after %d attempts: %w", maxAttempts, last)
}

type reconciler struct {
	r        *Repo
	v        *view
	refs     *refSet
	chain    *chainIndex
	cut      int                 // chain positions from here on are new
	children map[string][]string // first parent -> named commits not on the starting chain
	why      map[string]why      // why a commit was not used
	ignored  []ignored
	forks    []Fork
	rep      *Report
}

func (r *Repo) reconcileOnce(staging []string) (*Report, error) {
	v, err := r.newView()
	if err != nil {
		return nil, err
	}
	defer v.close()
	refs, err := r.loadRefs(staging)
	if err != nil {
		return nil, err
	}
	rc := &reconciler{
		r: r, v: v, refs: refs,
		children: map[string][]string{},
		why:      map[string]why{},
		rep:      &Report{OldTip: refs.mainTip},
	}
	if err := rc.start(); err != nil {
		return nil, err
	}
	rc.indexChildren()
	if err := rc.settle(); err != nil {
		return nil, err
	}
	if res := v.policyAt(rc.chain.tip()); res.err != nil {
		return nil, fmt.Errorf("reconcile: the policy at the tip %s is invalid (run verify): %w", short(rc.chain.tip()), res.err)
	}
	ops := rc.plan()
	if v.fatal != nil {
		return nil, fmt.Errorf("reconcile: %w", v.fatal)
	}
	tip := rc.chain.tip()
	old := refs.mainTip
	if old == "" {
		old = gitx.ZeroOID
	}
	if tip != refs.mainTip {
		ops = append([]gitx.RefOp{{Ref: mainRef, New: tip, Old: old}}, ops...)
	} else if len(ops) > 0 {
		ops = append([]gitx.RefOp{{Ref: mainRef, Old: old, Verify: true}}, ops...)
	}
	if beforeRefWrite != nil {
		beforeRefWrite()
	}
	if err := r.git.UpdateRefs("localgit reconcile", ops); err != nil {
		return nil, &conflictError{err}
	}
	r.chain = rc.chain

	rep := rc.rep
	rep.NewTip = tip
	rep.Advanced = append([]string(nil), rc.chain.list[rc.cut:]...)
	rep.Forks = rc.forks
	rep.setIgnored(rc.ignored)
	rep.Branch = r.updateBranch(v.policyAt(tip).pol.Branch, tip)
	return rep, nil
}

// start sets up the chain: from the current tip, or from genesis right after
// Join.
func (rc *reconciler) start() error {
	r, v := rc.r, rc.v
	if rc.rep.OldTip == "" {
		if _, err := v.commit(r.genesis); err != nil {
			if v.fatal != nil {
				return v.fatal
			}
			return fmt.Errorf("%w (%s): %v", ErrNoGenesis, short(r.genesis), err)
		}
		if res := v.policyAt(r.genesis); res.err != nil {
			return fmt.Errorf("genesis %s has no valid policy: %w", short(r.genesis), res.err)
		}
		rc.chain = newChain([]string{r.genesis})
		return nil
	}
	c, err := r.loadChain(v, rc.rep.OldTip)
	if err != nil {
		return err
	}
	rc.chain = c
	rc.cut = len(c.list)
	return nil
}

// indexChildren reads every commit named by a ref that is not on the chain
// and files it under its first parent.
func (rc *reconciler) indexChildren() {
	seen := map[string]bool{}
	add := func(c string) {
		if seen[c] || rc.chain.has(c) {
			return
		}
		seen[c] = true
		info, err := rc.v.commit(c)
		if err != nil {
			rc.why[c] = why{err.Error(), true}
			return
		}
		p := info.firstParent()
		if p == "" {
			rc.why[c] = why{"it has no parent", true}
			return
		}
		rc.children[p] = append(rc.children[p], c)
	}
	for c := range rc.refs.approvals {
		add(c)
	}
	for c := range rc.refs.candidates {
		add(c)
	}
	for _, list := range rc.children {
		sort.Strings(list)
	}
}

// settle runs the override and advance rules until neither changes the chain.
func (rc *reconciler) settle() error {
	limit := 4*len(rc.refs.approvals) + 4*len(rc.refs.candidates) + 4
	for i := 0; i <= limit; i++ {
		rc.forks = nil
		if rc.override() {
			continue
		}
		if rc.advance() {
			continue
		}
		return nil
	}
	return errors.New("reconcile: the chain did not settle")
}

// override looks for valid steps from chain commits other than the tip,
// earliest first. An admin-class step replaces the chain's own child Y when Y
// is not admin-class and nothing after the fork point changed the policy.
// Every other valid step there is a fork, reported and left alone.
func (rc *reconciler) override() bool {
	type fork struct {
		p string
		i int
	}
	var at []fork
	for p := range rc.children {
		if i, ok := rc.chain.pos[p]; ok && i < len(rc.chain.list)-1 {
			at = append(at, fork{p, i})
		}
	}
	sort.Slice(at, func(a, b int) bool { return at[a].i < at[b].i })
	for _, f := range at {
		y := rc.chain.list[f.i+1]
		var valid, admin []step
		for _, x := range rc.children[f.p] {
			if rc.chain.has(x) {
				continue
			}
			s := rc.v.evalStep(f.p, x, rc.refs.approvals[x])
			switch {
			case s.err != nil:
				rc.why[x] = why{"not a valid step: " + s.err.Error(), true}
			case s.class == policy.ClassNone:
				rc.why[x] = why{fmt.Sprintf("its parent %s is no longer the tip", short(f.p)), false}
			default:
				valid = append(valid, s)
				if s.class == policy.ClassAdmins {
					admin = append(admin, s)
				}
			}
		}
		if len(admin) > 0 && rc.overridable(f.i) {
			x := admin[0]
			if len(admin) > 1 {
				rc.equivocation(f.p, admin)
			}
			dropped := append([]string(nil), rc.chain.list[f.i+1:]...)
			rc.chain.truncate(f.i + 1)
			rc.chain.push(x.commit)
			rc.cut = min(rc.cut, f.i+1)
			rc.rep.Overrides = append(rc.rep.Overrides, Override{Parent: f.p, Adopted: x.commit, Dropped: dropped})
			return true
		}
		for _, s := range valid {
			rc.forks = append(rc.forks, Fork{Parent: f.p, Kept: y, Rejected: s.commit, Signers: rc.names(f.p, s.signers)})
			rc.why[s.commit] = why{fmt.Sprintf("fork at %s: the chain keeps %s", short(f.p), short(y)), false}
		}
	}
	return false
}

// overridable reports whether the chain after position i may be replaced:
// its first commit Y is not admin-class with the approvals we hold, and no
// commit after position i changes the policy file (finality guard).
func (rc *reconciler) overridable(i int) bool {
	list := rc.chain.list
	ys := rc.v.evalStep(list[i], list[i+1], rc.refs.approvals[list[i+1]])
	if ys.err != nil || ys.class == policy.ClassAdmins {
		return false
	}
	for j := i + 1; j < len(list); j++ {
		a, b := rc.v.policyAt(list[j-1]), rc.v.policyAt(list[j])
		if a.err != nil || b.err != nil || a.blob != b.blob {
			return false
		}
	}
	return true
}

// advance extends the chain by the best valid step from the tip: admin class
// over maintainers class, then the lowest oid.
func (rc *reconciler) advance() bool {
	t := rc.chain.tip()
	var best []step
	for _, x := range rc.children[t] {
		if rc.chain.has(x) {
			continue
		}
		s := rc.v.evalStep(t, x, rc.refs.approvals[x])
		switch {
		case s.err != nil:
			rc.why[x] = why{"not a valid step: " + s.err.Error(), true}
		case s.class == policy.ClassNone:
			// An open candidate still waiting for approvals.
		case len(best) == 0 || s.class > best[0].class:
			best = []step{s}
		case s.class == best[0].class:
			best = append(best, s)
		}
	}
	if len(best) == 0 {
		return false
	}
	if len(best) > 1 {
		rc.equivocation(t, best)
	}
	rc.chain.push(best[0].commit) // children are sorted: lowest oid first
	return true
}

func (rc *reconciler) equivocation(p string, steps []step) {
	count := map[string]int{}
	var commits []string
	for _, s := range steps {
		commits = append(commits, s.commit)
		for _, fp := range s.signers {
			count[fp]++
		}
	}
	var double []string
	for fp, n := range count {
		if n > 1 {
			double = append(double, fp)
		}
	}
	for _, e := range rc.rep.Equivocations {
		if e.Parent == p && strings.Join(e.Commits, ",") == strings.Join(commits, ",") {
			return
		}
	}
	rc.rep.Equivocations = append(rc.rep.Equivocations, Equivocation{Parent: p, Commits: commits, Signers: rc.names(p, double)})
}

// names returns the names, in the policy at p, of the given keys that are in
// it. Keys the policy does not know cannot matter and are left out.
func (rc *reconciler) names(p string, fps []string) []string {
	pol := rc.v.policyAt(p).pol
	var out []string
	for _, fp := range fps {
		if pol == nil {
			break
		}
		if n := pol.NameOf(fp); n != "" {
			out = append(out, n)
		}
	}
	return sortedCopy(out)
}

func (rc *reconciler) ignore(name, text string, bad bool) {
	rc.ignored = append(rc.ignored, ignored{name, why{text, bad}})
}

// reason explains why the refs of commit c are not kept.
func (rc *reconciler) reason(c string) why {
	if w, ok := rc.why[c]; ok {
		return w
	}
	info, err := rc.v.commit(c)
	if err != nil {
		return why{err.Error(), true}
	}
	p := info.firstParent()
	if rc.chain.has(p) {
		return why{fmt.Sprintf("its parent %s is no longer the tip", short(p)), false}
	}
	return why{fmt.Sprintf("its first parent %s is not on the chain", short(p)), false}
}

// plan decides which refs to store from staging and which local refs to
// delete, given the final chain:
//   - approvals of chain commits by keys in the policy that judged them;
//   - candidates whose first parent is the tip and that carry a valid policy,
//     with their approvals by keys in the policy at the tip;
//   - nothing else. Local candidates and approvals of commits that are
//     neither on the chain nor children of the tip are stale and deleted.
func (rc *reconciler) plan() []gitx.RefOp {
	tip := rc.chain.tip()
	tipPol := rc.v.policyAt(tip).pol
	byRef := map[string]int{}
	var ops []gitx.RefOp
	set := func(op gitx.RefOp) {
		if i, ok := byRef[op.Ref]; ok {
			ops[i] = op
			return
		}
		byRef[op.Ref] = len(ops)
		ops = append(ops, op)
	}
	held := map[string]bool{} // a usable local ref exists, or one is being stored
	store := func(kind refKind, x ref, name string) {
		k := localKey(kind, x.key())
		old := gitx.ZeroOID
		if l, ok := rc.refs.local[k]; ok {
			old = l.target // a broken local ref being replaced
		}
		set(gitx.RefOp{Ref: name, New: x.target, Old: old})
		held[k] = true
		rc.rep.Stored++
	}
	remove := func(x ref) { set(gitx.RefOp{Ref: x.name, Old: x.target}) }

	commits := make([]string, 0, len(rc.refs.approvals)+len(rc.refs.candidates))
	for c := range rc.refs.approvals {
		commits = append(commits, c)
	}
	for c := range rc.refs.candidates {
		if _, dup := rc.refs.approvals[c]; !dup {
			commits = append(commits, c)
		}
	}
	sort.Strings(commits)

	for _, c := range commits {
		onChain := rc.chain.has(c)
		child := false
		var childErr error
		if !onChain {
			if info, err := rc.v.commit(c); err == nil && info.firstParent() == tip {
				child = true
				childErr = rc.v.policyAt(c).err
			}
		}
		for _, x := range rc.refs.candidates[c] {
			k := localKey(kindCandidate, x.key())
			switch {
			case x.target != c:
				if x.local {
					remove(x)
				}
				rc.ignore(x.name, fmt.Sprintf("points at %s, not at the commit it names", short(x.target)), true)
			case x.local && (onChain || child):
				held[k] = true
			case x.local:
				remove(x)
				rc.rep.Removed++
			case onChain || held[k]:
			case child && childErr == nil:
				store(kindCandidate, x, candidateRef(c))
			case child:
				rc.ignore(x.name, "invalid policy: "+childErr.Error(), true)
			default:
				rc.ignored = append(rc.ignored, ignored{x.name, rc.reason(c)})
			}
		}
		for _, a := range rc.refs.approvals[c] {
			k := localKey(kindApproval, a.key())
			switch {
			case a.local && onChain && rc.chain.pos[c] < rc.cut:
				// Checked when it was stored; Verify checks it again.
				held[k] = true
			case a.local && (onChain || child):
				if err := rc.v.checkApproval(a); err != nil {
					remove(a)
					rc.ignore(a.name, err.Error(), true)
				} else {
					held[k] = true
				}
			case a.local:
				remove(a)
				rc.rep.Removed++
			case held[k]:
			case onChain:
				if problem := rc.chainApprovalProblem(c, a); problem != "" {
					rc.ignore(a.name, problem, true)
				} else {
					store(kindApproval, a, approvalRef(c, a.fp))
				}
			case child:
				if childErr != nil {
					rc.ignore(a.name, "invalid policy: "+childErr.Error(), true)
				} else if tipPol.NameOf(a.fp) == "" {
					rc.ignore(a.name, "the signer is not in the policy", true)
				} else if err := rc.v.checkApproval(a); err != nil {
					rc.ignore(a.name, err.Error(), true)
				} else {
					store(kindApproval, a, approvalRef(c, a.fp))
				}
			default:
				rc.ignored = append(rc.ignored, ignored{a.name, rc.reason(c)})
			}
		}
	}
	for _, x := range rc.refs.bad {
		if x.local {
			remove(x)
		}
		rc.ignore(x.name, "not a valid localgit ref name", true)
	}
	return ops
}

// chainApprovalProblem says why a staged approval of chain commit c is not
// worth keeping, or "" if it is valid and by a key of the policy that judged c.
func (rc *reconciler) chainApprovalProblem(c string, a ref) string {
	i := rc.chain.pos[c]
	if i == 0 {
		return "the genesis commit needs no approval"
	}
	if pp := rc.v.policyAt(rc.chain.list[i-1]); pp.err != nil || pp.pol.NameOf(a.fp) == "" {
		return "the signer is not in the policy"
	}
	if err := rc.v.checkApproval(a); err != nil {
		return err.Error()
	}
	return ""
}

// updateBranch fast-forwards refs/heads/<branch> to tip when it is an
// ancestor of tip, through `git merge --ff-only` where it is checked out. It
// never resets or rewrites the branch. On a repository with no commits yet it
// creates the branch and checks it out.
func (r *Repo) updateBranch(branch, tip string) BranchResult {
	name := "refs/heads/" + branch
	res, err := r.moveBranch(name, branch, tip)
	res.Name = branch
	if err != nil {
		// Another process may have made the same update meanwhile.
		if now, _, e := r.branchState(name); e == nil && now == tip {
			return BranchResult{Name: branch, State: BranchUpToDate}
		}
		res.Detail = err.Error()
	}
	return res
}

// moveBranch does the work of updateBranch. On error the result holds the
// state to report.
func (r *Repo) moveBranch(name, branch, tip string) (BranchResult, error) {
	cur, worktree, err := r.branchState(name)
	if err != nil {
		return BranchResult{State: BranchError}, err
	}
	if cur == tip {
		return BranchResult{State: BranchUpToDate}, nil
	}
	if cur == "" {
		if _, err := r.git.Run("rev-parse", "-q", "--verify", "HEAD"); gitx.ExitCode(err) == 1 {
			if _, err := r.git.RunUser(nil, "checkout", "-q", "-b", branch, tip, "--"); err != nil {
				return BranchResult{State: BranchDirty}, err
			}
			return BranchResult{State: BranchCreated, Detail: "checked out"}, nil
		}
		err := r.git.UpdateRefs("localgit: create "+branch, []gitx.RefOp{{Ref: name, New: tip, Old: gitx.ZeroOID}})
		if err != nil {
			return BranchResult{State: BranchError}, err
		}
		return BranchResult{State: BranchCreated}, nil
	}
	behind, err := r.isAncestor(cur, tip)
	if err != nil {
		return BranchResult{State: BranchError}, err
	}
	if !behind {
		ahead, err := r.isAncestor(tip, cur)
		if err != nil {
			return BranchResult{State: BranchError}, err
		}
		if ahead {
			return BranchResult{State: BranchAhead}, nil
		}
		return BranchResult{State: BranchDiverged}, nil
	}
	if worktree != "" {
		if _, err := gitx.New(worktree).RunUser(nil, "merge", "--ff-only", "-q", tip); err != nil {
			return BranchResult{State: BranchDirty}, err
		}
	} else {
		err := r.git.UpdateRefs("localgit: fast-forward "+branch, []gitx.RefOp{{Ref: name, New: tip, Old: cur}})
		if err != nil {
			return BranchResult{State: BranchError}, err
		}
	}
	return BranchResult{State: BranchFastForwarded}, nil
}

// branchState returns the branch's commit ("" if it does not exist) and the
// work tree it is checked out in ("" if none).
func (r *Repo) branchState(name string) (oid, worktree string, err error) {
	out, err := r.git.Run("for-each-ref", "--format=%(refname) %(objectname) %(worktreepath)", name)
	if err != nil {
		return "", "", err
	}
	for _, line := range strings.Split(out, "\n") {
		ref, rest, _ := strings.Cut(line, " ")
		if ref != name {
			continue
		}
		oid, worktree, _ = strings.Cut(rest, " ")
		return oid, worktree, nil
	}
	return "", "", nil
}
