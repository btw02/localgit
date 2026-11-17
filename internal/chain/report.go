package chain

import (
	"fmt"
	"sort"
	"strings"
	"unicode"
)

// Report says what one Reconcile did.
type Report struct {
	OldTip string // "" if there was no tip yet
	NewTip string
	// Advanced lists the commits that joined the chain, oldest first,
	// including those adopted by an override.
	Advanced      []string
	Overrides     []Override
	Forks         []Fork
	Equivocations []Equivocation
	// Ignored counts refs that were not used and not kept: malformed,
	// unverifiable, not authorised or not connected to the chain.
	// IgnoredReasons explains the first few of them.
	Ignored        int
	IgnoredReasons []string
	Stored         int // refs copied from staging into refs/localgit/
	Removed        int // stale refs deleted from refs/localgit/
	Branch         BranchResult
}

// Override records an admin-approved commit that replaced part of the chain.
type Override struct {
	Parent  string
	Adopted string
	Dropped []string // the replaced chain commits, oldest first
}

// Fork records a valid step that lost against the chain's own child of
// Parent and was not adopted.
type Fork struct {
	Parent   string
	Kept     string
	Rejected string
	Signers  []string // names (from the policy at Parent) of the keys that approved Rejected
}

// Equivocation records several valid sibling steps of the same class.
type Equivocation struct {
	Parent  string
	Commits []string
	Signers []string // names of the keys that approved more than one of Commits
}

// BranchState says what happened to the user's copy of the protected branch.
type BranchState string

const (
	BranchUpToDate      BranchState = "up to date"
	BranchCreated       BranchState = "created"
	BranchFastForwarded BranchState = "fast-forwarded"
	BranchAhead         BranchState = "left alone: it has commits that are not on the chain yet"
	BranchDiverged      BranchState = "left alone: it has diverged from the chain"
	BranchDirty         BranchState = "left alone: git refused to fast-forward the work tree"
	BranchError         BranchState = "left alone: error"
)

// BranchResult is the outcome for refs/heads/<Name>.
type BranchResult struct {
	Name   string
	State  BranchState
	Detail string // git's message when the update failed
}

const maxReasons = 20

// why is the reason an input was not used. bad marks inputs that are wrong
// in themselves (malformed, unverifiable, unauthorised) as opposed to ones
// that are merely not connected to the chain; bad ones are listed first.
type why struct {
	text string
	bad  bool
}

type ignored struct {
	ref string
	why
}

// setIgnored fills Ignored and IgnoredReasons, bad inputs first.
func (rep *Report) setIgnored(list []ignored) {
	sort.SliceStable(list, func(i, j int) bool { return list[i].bad && !list[j].bad })
	rep.Ignored = len(list)
	for _, x := range list[:min(len(list), maxReasons)] {
		rep.IgnoredReasons = append(rep.IgnoredReasons, clean(x.ref+": "+x.text, 300))
	}
}

// clean makes text from untrusted objects safe to print on a terminal.
func clean(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == max {
			b.WriteString("...")
			break
		}
		if !unicode.IsPrint(r) {
			r = '?'
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func short(oid string) string {
	if len(oid) > 12 {
		return oid[:12]
	}
	return oid
}

func shortList(oids []string) string {
	s := make([]string, len(oids))
	for i, o := range oids {
		s[i] = short(o)
	}
	return strings.Join(s, ", ")
}

func sortedCopy(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return out
}

func (rep *Report) String() string {
	var b strings.Builder
	switch {
	case rep.NewTip == "":
		b.WriteString("main: no tip yet\n")
	case rep.OldTip == rep.NewTip:
		fmt.Fprintf(&b, "main: unchanged at %s\n", short(rep.NewTip))
	case rep.OldTip == "":
		fmt.Fprintf(&b, "main: started at genesis, now at %s\n", short(rep.NewTip))
	default:
		fmt.Fprintf(&b, "main: %s -> %s\n", short(rep.OldTip), short(rep.NewTip))
	}
	if len(rep.Advanced) > 0 {
		fmt.Fprintf(&b, "  accepted %d commit(s): %s\n", len(rep.Advanced), shortList(rep.Advanced))
	}
	for _, o := range rep.Overrides {
		fmt.Fprintf(&b, "override at %s: adopted admin-approved %s, dropped %s\n",
			short(o.Parent), short(o.Adopted), shortList(o.Dropped))
	}
	for _, f := range rep.Forks {
		fmt.Fprintf(&b, "fork at %s: kept %s, rejected %s (approved by %s)\n",
			short(f.Parent), short(f.Kept), short(f.Rejected), clean(strings.Join(f.Signers, ", "), 300))
	}
	for _, e := range rep.Equivocations {
		fmt.Fprintf(&b, "equivocation at %s: %s approved more than one of %s\n",
			short(e.Parent), clean(strings.Join(e.Signers, ", "), 300), shortList(e.Commits))
	}
	if rep.Ignored > 0 {
		fmt.Fprintf(&b, "ignored %d input(s):\n", rep.Ignored)
		for _, r := range rep.IgnoredReasons {
			fmt.Fprintf(&b, "  %s\n", r)
		}
		if rep.Ignored > len(rep.IgnoredReasons) {
			fmt.Fprintf(&b, "  ... and %d more\n", rep.Ignored-len(rep.IgnoredReasons))
		}
	}
	if rep.Stored > 0 || rep.Removed > 0 {
		fmt.Fprintf(&b, "refs: stored %d, removed %d stale\n", rep.Stored, rep.Removed)
	}
	if rep.Branch.Name != "" {
		fmt.Fprintf(&b, "branch %s: %s", clean(rep.Branch.Name, 200), rep.Branch.State)
		if rep.Branch.Detail != "" {
			fmt.Fprintf(&b, " (%s)", clean(rep.Branch.Detail, 300))
		}
		b.WriteString("\n")
	}
	return b.String()
}
