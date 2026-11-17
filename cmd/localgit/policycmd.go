package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/policy"
)

func cmdPolicy(args []string) error {
	const usage = "show | check | add --group G --name N --key K [--threshold T] | remove --group G --name N [--threshold T]"
	if len(args) == 0 {
		return errors.New("usage: localgit policy " + usage)
	}
	switch args[0] {
	case "show":
		return policyShow(args[1:])
	case "check":
		return policyCheck(args[1:])
	case "add", "remove":
		return policyEdit(args[0], args[1:])
	}
	return fmt.Errorf("unknown policy command %q; usage: localgit policy %s", args[0], usage)
}

// workTreePolicy reads the policy file from the work tree.
func workTreePolicy(dir string) (*policy.Policy, []byte, error) {
	path := filepath.Join(dir, filepath.FromSlash(policy.Path))
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read %s: %w (check out a branch that has it, such as main)", policy.Path, err)
	}
	p, err := policy.Parse(data)
	if err != nil {
		return nil, nil, fmt.Errorf("%s in the work tree is invalid: %w", policy.Path, err)
	}
	return p, data, nil
}

func policyShow(args []string) error {
	fs := newFlags("policy show", "")
	if _, err := parse(fs, "", args, 0, 0); err != nil {
		return err
	}
	repo, err := openRepo()
	if err != nil {
		return err
	}
	tipPol, err := repo.Policy()
	if err != nil {
		return err
	}
	fmt.Printf("policy at the tip of %s:\n", tipPol.Branch)
	printGroup("admins", &tipPol.Admins)
	printGroup("maintainers", &tipPol.Maintainers)
	fmt.Printf("readers (%d)\n", len(tipPol.Readers))
	printMembers(tipPol.Readers)
	if wt, _, err := workTreePolicy(repo.Dir()); err == nil {
		a, _ := tipPol.Marshal()
		b, _ := wt.Marshal()
		if !bytes.Equal(a, b) {
			fmt.Println("\nthe policy file in the work tree differs from this; see `localgit policy check`")
		}
	}
	return nil
}

func printGroup(name string, g *policy.Group) {
	fmt.Printf("%s: %d of %d must approve\n", name, g.Threshold, len(g.Members))
	printMembers(g.Members)
}

func printMembers(ms []policy.Member) {
	for _, m := range ms {
		fp := "?"
		if pub, err := identity.ParseAuthorizedKey(m.Key); err == nil {
			fp = short(identity.Fingerprint(pub))
		}
		fmt.Printf("  %-16s %s\n", printable(m.Name), fp)
	}
}

func policyCheck(args []string) error {
	fs := newFlags("policy check", "")
	if _, err := parse(fs, "", args, 0, 0); err != nil {
		return err
	}
	repo, err := openRepo()
	if err != nil {
		return err
	}
	wt, _, err := workTreePolicy(repo.Dir())
	if err != nil {
		return err
	}
	fmt.Printf("%s in the work tree is valid\n", policy.Path)
	tipPol, err := repo.Policy()
	if err != nil {
		fmt.Printf("(cannot compare with the tip: %v)\n", err)
		return nil
	}
	changes := describeChanges(tipPol, wt)
	if len(changes) == 0 {
		fmt.Println("it is the same as the policy at the tip")
		return nil
	}
	fmt.Println("compared with the policy at the tip:")
	for _, c := range changes {
		fmt.Println("  " + c)
	}
	fmt.Println("a change to the policy needs the approval of the admins, maintainers cannot authorise it")
	return nil
}

// describeChanges lists the differences between two policies in words.
func describeChanges(old, cur *policy.Policy) []string {
	var out []string
	if old.Branch != cur.Branch {
		out = append(out, fmt.Sprintf("branch: %s -> %s", old.Branch, cur.Branch))
	}
	groups := []struct {
		name     string
		old, cur []policy.Member
		oT, cT   int
		hasT     bool
	}{
		{"admins", old.Admins.Members, cur.Admins.Members, old.Admins.Threshold, cur.Admins.Threshold, true},
		{"maintainers", old.Maintainers.Members, cur.Maintainers.Members, old.Maintainers.Threshold, cur.Maintainers.Threshold, true},
		{"readers", old.Readers, cur.Readers, 0, 0, false},
	}
	for _, g := range groups {
		for _, m := range g.cur {
			if !hasMember(g.old, m) {
				out = append(out, fmt.Sprintf("+ %s: %s", g.name, printable(m.Name)))
			}
		}
		for _, m := range g.old {
			if !hasMember(g.cur, m) {
				out = append(out, fmt.Sprintf("- %s: %s", g.name, printable(m.Name)))
			}
		}
		if g.hasT && g.oT != g.cT {
			out = append(out, fmt.Sprintf("%s threshold: %d -> %d", g.name, g.oT, g.cT))
		}
	}
	return out
}

func hasMember(list []policy.Member, m policy.Member) bool {
	for _, x := range list {
		if x == m {
			return true
		}
	}
	return false
}

func policyEdit(verb string, args []string) error {
	usage := "--group admins|maintainers|readers --name NAME"
	if verb == "add" {
		usage += " --key 'ssh-ed25519 AAAA...'"
	}
	usage += " [--threshold N]"
	fs := newFlags("policy "+verb, usage)
	group := fs.String("group", "", "admins, maintainers or readers")
	name := fs.String("name", "", "member name")
	key := fs.String("key", "", "member's public key line (from `localgit key`)")
	threshold := fs.Int("threshold", 0, "approvals needed; default is the smallest strict majority of the new group size")
	if _, err := parse(fs, usage, args, 0, 0); err != nil {
		return err
	}
	thresholdSet := false
	fs.Visit(func(f *flag.Flag) { thresholdSet = thresholdSet || f.Name == "threshold" })
	if *name == "" || *group == "" || (verb == "add" && *key == "") {
		return errors.New("usage: localgit policy " + verb + " " + usage)
	}

	repo, err := openRepo()
	if err != nil {
		return err
	}
	pol, _, err := workTreePolicy(repo.Dir())
	if err != nil {
		return err
	}
	var members *[]policy.Member
	var grp *policy.Group
	switch *group {
	case "admins":
		grp = &pol.Admins
	case "maintainers":
		grp = &pol.Maintainers
	case "readers":
		if thresholdSet {
			return errors.New("readers have no threshold")
		}
	default:
		return fmt.Errorf("unknown group %q: use admins, maintainers or readers", *group)
	}
	if grp != nil {
		members = &grp.Members
	} else {
		members = &pol.Readers
	}

	if verb == "add" {
		pub, err := identity.ParseAuthorizedKey(*key)
		if err != nil {
			return fmt.Errorf("--key: %w", err)
		}
		*members = append(*members, policy.Member{Name: *name, Key: identity.MarshalAuthorizedKey(pub)})
	} else {
		kept := (*members)[:0:0]
		for _, m := range *members {
			if m.Name != *name {
				kept = append(kept, m)
			}
		}
		if len(kept) == len(*members) {
			return fmt.Errorf("no member named %q in %s", *name, *group)
		}
		*members = kept
	}

	msg := ""
	if grp != nil {
		if thresholdSet {
			grp.Threshold = *threshold
			msg = fmt.Sprintf("%s threshold set to %d as requested", *group, grp.Threshold)
		} else {
			grp.Threshold = majority(len(grp.Members))
			msg = fmt.Sprintf("%s threshold set to %d (smallest strict majority of %d)", *group, grp.Threshold, len(grp.Members))
		}
	}
	if err := pol.Validate(); err != nil {
		return fmt.Errorf("the change would make the policy invalid: %w", err)
	}
	data, err := pol.Marshal()
	if err != nil {
		return err
	}
	path := filepath.Join(repo.Dir(), filepath.FromSlash(policy.Path))
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	fmt.Printf("%s %s %s in %s\n", verb, *name, map[string]string{"add": "to", "remove": "from"}[verb], policy.Path)
	if msg != "" {
		fmt.Println(msg)
	}
	fmt.Println("Nothing is committed yet. Next:")
	fmt.Println("  git switch -c policy-change")
	fmt.Printf("  git add %s && git commit -m 'policy: %s %s'\n", policy.Path, verb, *name)
	fmt.Println("  localgit propose            (prints the candidate id)")
	fmt.Println("  localgit approve ID         (a policy change needs the admins' approval, not the maintainers')")
	return nil
}

// majority is the smallest strict majority of n; 0 for an empty group.
func majority(n int) int {
	if n == 0 {
		return 0
	}
	return n/2 + 1
}
