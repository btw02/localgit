package chain

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/btw02/localgit/internal/gitx"
	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/policy"
)

const (
	localRoot   = "refs/localgit"
	mainRef     = localRoot + "/main"
	stagingRoot = "refs/lg-staging/"
)

func candidateRef(commit string) string { return localRoot + "/candidates/" + commit }

func approvalRef(commit, fp string) string {
	return localRoot + "/approvals/" + commit + "/" + fp
}

type refKind int

const (
	kindBad refKind = iota
	kindMain
	kindCandidate
	kindApproval
)

// parseRefName classifies the part of a ref name below refs/localgit/ (or
// below a staging prefix). Ref names are chosen by whoever we fetched from, so
// anything that is not exactly one of the three shapes is rejected.
func parseRefName(rest string) (kind refKind, commit, fp string) {
	if rest == "main" {
		return kindMain, "", ""
	}
	parts := strings.Split(rest, "/")
	switch {
	case len(parts) == 2 && parts[0] == "candidates" && gitx.IsOID(parts[1]):
		return kindCandidate, parts[1], ""
	case len(parts) == 3 && parts[0] == "approvals" && gitx.IsOID(parts[1]) && gitx.IsFingerprint(parts[2]):
		return kindApproval, parts[1], parts[2]
	}
	return kindBad, "", ""
}

// ref is one candidate or approval ref, local or staged.
type ref struct {
	name   string // full ref name
	kind   refKind
	commit string // commit named by the ref
	fp     string // signer fingerprint named by an approval ref
	target string // object the ref points at
	local  bool
}

// key identifies what a ref stands for independently of where it is stored.
func (x ref) key() string { return x.commit + "/" + x.fp }

// refSet is every localgit ref of interest, grouped by the commit it names.
type refSet struct {
	mainTip    string
	approvals  map[string][]ref // by commit; local refs first
	candidates map[string][]ref
	local      map[string]ref // local refs by kind+key
	bad        []ref          // refs whose name has no valid shape
}

func localKey(kind refKind, key string) string { return fmt.Sprint(kind) + ":" + key }

// validStagingPrefix accepts refs/lg-staging/<name> with one plain component.
func validStagingPrefix(p string) bool {
	name, ok := strings.CutPrefix(p, stagingRoot)
	if !ok || name == "" || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".lock") {
		return false
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// loadRefs lists refs/localgit and the staging namespaces with one
// for-each-ref call. Only object ids and names are listed: asking git for the
// object type would make it die on a ref whose object is missing.
func (r *Repo) loadRefs(staging []string) (*refSet, error) {
	args := []string{"for-each-ref", "--format=%(objectname) %(refname)", localRoot}
	args = append(args, staging...)
	out, err := r.git.Run(args...)
	if err != nil {
		return nil, fmt.Errorf("list refs: %w", err)
	}
	rs := &refSet{approvals: map[string][]ref{}, candidates: map[string][]ref{}, local: map[string]ref{}}
	var stagedRefs []ref
	for _, line := range strings.Split(out, "\n") {
		target, name, ok := strings.Cut(line, " ")
		if !ok || !gitx.IsOID(target) {
			continue
		}
		var rest string
		local := false
		if s, ok := strings.CutPrefix(name, localRoot+"/"); ok {
			rest, local = s, true
		} else {
			for _, p := range staging {
				if s, ok := strings.CutPrefix(name, p+"/"); ok {
					rest = s
					break
				}
			}
			if rest == "" {
				continue
			}
		}
		kind, commit, fp := parseRefName(rest)
		x := ref{name: name, kind: kind, commit: commit, fp: fp, target: target, local: local}
		switch {
		case kind == kindMain && local:
			rs.mainTip = target
		case kind == kindMain:
			// A peer's tip is never followed; only approvals move ours.
		case kind == kindBad:
			// Unknown refs directly in refs/localgit/ are not ours to judge.
			if !local || strings.HasPrefix(rest, "candidates/") || strings.HasPrefix(rest, "approvals/") {
				rs.bad = append(rs.bad, x)
			}
		case local:
			rs.local[localKey(kind, x.key())] = x
			rs.add(x)
		default:
			stagedRefs = append(stagedRefs, x)
		}
	}
	for _, x := range stagedRefs {
		rs.add(x)
	}
	return rs, nil
}

func (rs *refSet) add(x ref) {
	if x.kind == kindApproval {
		rs.approvals[x.commit] = append(rs.approvals[x.commit], x)
	} else {
		rs.candidates[x.commit] = append(rs.candidates[x.commit], x)
	}
}

// hasLocal reports whether a local ref stands for the same thing as x.
func (rs *refSet) hasLocal(x ref) bool {
	_, ok := rs.local[localKey(x.kind, x.key())]
	return ok
}

// checkApproval verifies one approval ref completely: the ref points at a tag
// object signed by the key the ref name gives, and the signed payload is
// exactly the approval of the commit the ref name gives, for our genesis.
func (v *view) checkApproval(a ref) error {
	k := a.target + a.commit + a.fp
	if err, ok := v.checked[k]; ok {
		return err
	}
	err := v.verifyApproval(a)
	v.checked[k] = err
	return err
}

func (v *view) verifyApproval(a ref) error {
	obj, err := v.get(a.target, "tag", maxTagSize)
	if err != nil {
		return err
	}
	payload, key, err := identity.VerifyTag(obj)
	if err != nil {
		return err
	}
	if signer := identity.Fingerprint(key); signer != a.fp {
		return fmt.Errorf("signed by key %s, but the ref names key %s", short(signer), short(a.fp))
	}
	// Rebuild the payload we expect and compare bytes: this pins the object
	// and type headers, the tag name, the message and the repo and commit
	// lines. Only the tagger line is taken from the tag itself.
	want := identity.ApprovalPayload(a.commit, v.r.genesis, taggerOf(payload), a.fp)
	if bytes.Equal(payload, want) {
		return nil
	}
	object, typ, repo, commit, err := identity.ParseApprovalPayload(payload)
	switch {
	case err != nil:
		return err
	case object != a.commit || commit != a.commit:
		return fmt.Errorf("approval is for %q, but the ref names %s", object, short(a.commit))
	case typ != "commit":
		return fmt.Errorf("approval tags a %q, not a commit", typ)
	case repo != v.r.genesis:
		return fmt.Errorf("approval is for another repository (%q)", repo)
	}
	return fmt.Errorf("approval tag is not in the expected form")
}

// taggerOf returns the value of the fourth header line if it is the tagger.
func taggerOf(payload []byte) string {
	lines := strings.SplitN(string(payload), "\n", 5)
	if len(lines) < 5 {
		return ""
	}
	if t, ok := strings.CutPrefix(lines[3], "tagger "); ok {
		return t
	}
	return ""
}

// validSigners returns the distinct fingerprints with a valid approval among
// refs, which must all name the same commit. If only is not nil, other keys
// are skipped before any signature is checked, so approvals by throwaway keys
// cost nothing.
func (v *view) validSigners(refs []ref, only map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range refs {
		if only != nil && !only[a.fp] {
			continue
		}
		if !seen[a.fp] && v.checkApproval(a) == nil {
			seen[a.fp] = true
			out = append(out, a.fp)
		}
	}
	return sortedCopy(out)
}

// approvers returns the keys whose approvals can count under p: the admins
// and the maintainers.
func (v *view) approvers(p *policy.Policy) map[string]bool {
	if set, ok := v.members[p]; ok {
		return set
	}
	set := groupFingerprints(p.Admins)
	for fp := range groupFingerprints(p.Maintainers) {
		set[fp] = true
	}
	v.members[p] = set
	return set
}
