package main

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/btw02/localgit/internal/chain"
	"github.com/btw02/localgit/internal/gitx"
	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/policy"
)

func cmdPropose(args []string) error {
	const usage = "[REV] [-m MESSAGE]"
	fs := newFlags("propose", usage)
	msg := fs.String("m", "", "message of the candidate (default: the subject of REV)")
	pos, err := parse(fs, usage, args, 0, 1)
	if err != nil {
		return err
	}
	rev := "HEAD"
	if len(pos) == 1 {
		rev = pos[0]
	}
	repo, err := openRepo()
	if err != nil {
		return err
	}
	if *msg == "" {
		if strings.HasPrefix(rev, "-") {
			return fmt.Errorf("invalid revision %q", rev)
		}
		subject, err := gitx.New(repo.Dir()).Run("show", "-s", "--format=%s", "--end-of-options", rev)
		if err != nil {
			return fmt.Errorf("read the subject of %s: %w", rev, err)
		}
		*msg = subject
	}
	x, err := repo.Propose(rev, *msg)
	if err != nil {
		return err
	}
	fmt.Printf("proposed %s\n", x)
	if c, err := findCandidate(repo, x); err == nil {
		fmt.Println(printable(c.Subject))
		if c.Missing != "" {
			fmt.Println("it " + c.Missing)
		}
	}
	fmt.Printf("review with `localgit diff %s`, approve with `localgit approve %s`\n", short(x), short(x))
	fmt.Println("others see it when they sync from you (keep `localgit serve` running)")
	return nil
}

func cmdList(args []string) error {
	fs := newFlags("list", "")
	if _, err := parse(fs, "", args, 0, 0); err != nil {
		return err
	}
	repo, err := openRepo()
	if err != nil {
		return err
	}
	cands, err := repo.Candidates()
	if err != nil {
		return err
	}
	if len(cands) == 0 {
		fmt.Println("no open candidates")
		return nil
	}
	for _, c := range cands {
		fmt.Printf("%s  %s\n", short(c.Commit), printable(c.Subject))
		approvers := "nobody yet"
		if len(c.Approvers) > 0 {
			approvers = printable(strings.Join(c.Approvers, ", "))
		}
		fmt.Printf("    approved by: %s\n", approvers)
		if c.Missing != "" {
			fmt.Printf("    %s\n", printable(c.Missing))
		}
	}
	return nil
}

// findCandidate resolves an id or a prefix of at least 4 hex digits against
// the open candidates only.
func findCandidate(repo *chain.Repo, s string) (chain.Candidate, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	cands, err := repo.Candidates()
	if err != nil {
		return chain.Candidate{}, err
	}
	if len(s) < 4 {
		return chain.Candidate{}, fmt.Errorf("%q is too short: give at least 4 hex digits of the candidate id", s)
	}
	var found []chain.Candidate
	for _, c := range cands {
		if strings.HasPrefix(c.Commit, s) {
			found = append(found, c)
		}
	}
	switch len(found) {
	case 0:
		return chain.Candidate{}, fmt.Errorf("%s is not an open candidate (see `localgit list`)", s)
	case 1:
		return found[0], nil
	}
	return chain.Candidate{}, fmt.Errorf("%s is ambiguous; use more digits", s)
}

func cmdDiff(args []string) error {
	fs := newFlags("diff", "ID")
	pos, err := parse(fs, "ID", args, 1, 1)
	if err != nil {
		return err
	}
	repo, err := openRepo()
	if err != nil {
		return err
	}
	c, err := findCandidate(repo, pos[0])
	if err != nil {
		return err
	}
	tip, err := repo.Tip()
	if err != nil {
		return err
	}
	cmd := exec.Command("git", "diff", tip, c.Commit, "--")
	cmd.Dir = repo.Dir()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("git diff: %w", err)
	}
	return nil
}

func cmdApprove(args []string) error {
	const usage = "ID [--key PATH]"
	fs := newFlags("approve", usage)
	key := fs.String("key", "", "private key file")
	pos, err := parse(fs, usage, args, 1, 1)
	if err != nil {
		return err
	}
	n, err := openNode(*key)
	if err != nil {
		return err
	}
	c, err := findCandidate(n.Repo, pos[0])
	if err != nil {
		return err
	}
	rep, err := n.Repo.Approve(n.ID, c.Commit)
	if err != nil {
		return err
	}
	fmt.Printf("approved %s\n", short(c.Commit))
	fmt.Print(rep)
	if rep.NewTip == rep.OldTip {
		if after, err := findCandidate(n.Repo, c.Commit); err == nil && after.Missing != "" {
			fmt.Println("the candidate " + after.Missing)
		}
	}
	return nil
}

func cmdVerify(args []string) error {
	fs := newFlags("verify", "")
	if _, err := parse(fs, "", args, 0, 0); err != nil {
		return err
	}
	repo, err := openRepo()
	if err != nil {
		return err
	}
	if err := repo.Verify(); err != nil {
		return err
	}
	tip, _ := repo.Tip()
	fmt.Printf("ok: every step from the genesis %s to the tip %s is approved as the policy requires\n", short(repo.Genesis()), short(tip))
	return nil
}

func cmdStatus(args []string) error {
	fs := newFlags("status", "")
	key := fs.String("key", "", "private key file")
	if _, err := parse(fs, "", args, 0, 0); err != nil {
		return err
	}
	repo, err := openRepo()
	if err != nil {
		return err
	}
	fmt.Printf("repository id: %s\n", repo.Genesis())
	tip, err := repo.Tip()
	if err != nil {
		return err
	}
	if tip == "" {
		fmt.Println("tip: none yet; fetch it with `localgit sync --peer-key KEY --peer HOST:PORT`")
		return nil
	}
	g := gitx.New(repo.Dir())
	subject, _ := g.Run("show", "-s", "--format=%s", "--end-of-options", tip)
	fmt.Printf("tip: %s %s\n", short(tip), printable(subject))
	pol, err := repo.Policy()
	if err != nil {
		return err
	}
	fmt.Printf("your branch %s: %s\n", pol.Branch, branchState(g, pol.Branch, tip))
	cands, err := repo.Candidates()
	if err != nil {
		return err
	}
	fmt.Printf("open candidates: %d\n", len(cands))
	id, err := loadID(*key)
	if err != nil {
		fmt.Printf("you: unknown (%v)\n", err)
		return nil
	}
	fp := id.Fingerprint()
	if name := pol.NameOf(fp); name != "" {
		fmt.Printf("you: %s, %s (key %s)\n", printable(name), strings.Join(rolesOf(pol, fp), ", "), short(fp))
	} else {
		fmt.Printf("you: your key %s is not in the policy; ask an admin to add it\n", short(fp))
	}
	return nil
}

// rolesOf lists the groups the fingerprint is a member of.
func rolesOf(pol *policy.Policy, fp string) []string {
	var roles []string
	in := func(ms []policy.Member) bool {
		for _, m := range ms {
			if pub, err := identity.ParseAuthorizedKey(m.Key); err == nil && identity.Fingerprint(pub) == fp {
				return true
			}
		}
		return false
	}
	if in(pol.Admins.Members) {
		roles = append(roles, "admin")
	}
	if in(pol.Maintainers.Members) {
		roles = append(roles, "maintainer")
	}
	if in(pol.Readers) {
		roles = append(roles, "reader")
	}
	return roles
}

// branchState compares the user's branch with the tip in words.
func branchState(g *gitx.Git, branch, tip string) string {
	oid, err := g.Run("rev-parse", "-q", "--verify", "refs/heads/"+branch)
	if err != nil {
		return "does not exist yet"
	}
	if oid == tip {
		return "up to date"
	}
	count := func(rng string) int {
		out, err := g.Run("rev-list", "--count", rng)
		if err != nil {
			return -1
		}
		n, _ := strconv.Atoi(out)
		return n
	}
	behind, ahead := count(oid+".."+tip), count(tip+".."+oid)
	switch {
	case ahead == 0:
		return fmt.Sprintf("behind by %d commit(s); it moves on the next sync", behind)
	case behind == 0:
		return fmt.Sprintf("ahead by %d commit(s) that are not on main; propose them", ahead)
	}
	return fmt.Sprintf("diverged (%d ahead, %d behind); merge main into your work and propose it", ahead, behind)
}
