// Command localgit shares one protected git branch between colleagues on a
// LAN without a server. See the README.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"

	"github.com/btw02/localgit/internal/chain"
	"github.com/btw02/localgit/internal/gitx"
	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/node"
)

type command struct {
	name    string
	usage   string // arguments, for the help text
	summary string
	run     func(args []string) error
}

var commands []command

func init() {
	commands = []command{
		{"key", "[--key PATH]", "print your public key and fingerprint (works anywhere)", cmdKey},
		{"init", "[--name NAME] [--key PATH]", "make this repository a localgit repository with you as its admin", cmdInit},
		{"invite", "[--peer HOST:PORT]...", "print the command a colleague runs to clone this repository", cmdInvite},
		{"clone", "REPO-ID DIR --peer-key KEY [--peer HOST:PORT]...", "join a repository by fetching it from a peer", cmdClone},
		{"policy", "show | check | add | remove", "show, check or edit the policy file in the work tree", cmdPolicy},
		{"propose", "[REV] [-m MESSAGE]", "propose a branch or commit (default HEAD) for main", cmdPropose},
		{"list", "", "list open candidates and what they still need", cmdList},
		{"diff", "ID", "show what a candidate changes relative to main", cmdDiff},
		{"approve", "ID [--key PATH]", "sign an approval of a candidate", cmdApprove},
		{"sync", "[--peer HOST:PORT]... [--no-discover] [--wait 2s]", "fetch from peers once and update main", cmdSync},
		{"serve", "[--listen ADDR] [--interval 30s] [--no-mdns] [--peer HOST:PORT]...", "serve this repository and keep syncing", cmdServe},
		{"status", "", "show the repository, main, your branch and your role", cmdStatus},
		{"verify", "", "check the whole chain from genesis to main again", cmdVerify},
	}
}

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		printHelp(os.Stderr)
		return 1
	}
	name := args[0]
	if name == "help" || name == "-h" || name == "--help" {
		printHelp(os.Stdout)
		return 0
	}
	for _, c := range commands {
		if c.name != name {
			continue
		}
		err := c.run(args[1:])
		switch {
		case err == nil, errors.Is(err, errHelp):
			return 0
		default:
			fmt.Fprintln(os.Stderr, "localgit: "+err.Error())
			return 1
		}
	}
	fmt.Fprintf(os.Stderr, "localgit: unknown command %q; try `localgit help`\n", name)
	return 1
}

func printHelp(w io.Writer) {
	fmt.Fprintln(w, "localgit shares one protected git branch between colleagues on a LAN, without a server.")
	fmt.Fprint(w, "\nUsage: localgit COMMAND [ARGS]\n\n")
	for _, c := range commands {
		fmt.Fprintf(w, "  %-8s %s\n", c.name, c.summary)
		if c.usage != "" {
			fmt.Fprintf(w, "           localgit %s %s\n", c.name, c.usage)
		}
	}
	fmt.Fprintln(w, "\nThe key comes from --key, else `git config localgit.key`, else ~/.ssh/id_ed25519.")
}

// errHelp is returned after a command printed its own help.
var errHelp = errors.New("help")

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func newFlags(name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {
		fmt.Printf("Usage: localgit %s %s\n\n", name, usage)
		fs.SetOutput(os.Stdout)
		fs.PrintDefaults()
	}
	return fs
}

// parse parses args with flags and positional arguments in any order and
// checks how many positional arguments there are.
func parse(fs *flag.FlagSet, usage string, args []string, min, max int) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fs.Usage()
				return nil, errHelp
			}
			return nil, err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(pos) < min || len(pos) > max {
		return nil, fmt.Errorf("usage: localgit %s %s", fs.Name(), usage)
	}
	return pos, nil
}

// keyPath picks the private key: the flag, else git config localgit.key, else
// the default ssh key.
func keyPath(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	if p, err := gitx.New(".").Run("config", "--get", "localgit.key"); err == nil && p != "" {
		return p
	}
	return "~/.ssh/id_ed25519"
}

func loadID(flagValue string) (*identity.Identity, error) {
	id, err := identity.Load(keyPath(flagValue))
	if err != nil {
		return nil, fmt.Errorf("load your key: %w", err)
	}
	return id, nil
}

func openRepo() (*chain.Repo, error) { return chain.Open(".") }

func openNode(keyFlag string) (*node.Node, error) {
	repo, err := openRepo()
	if err != nil {
		return nil, err
	}
	id, err := loadID(keyFlag)
	if err != nil {
		return nil, err
	}
	return &node.Node{Repo: repo, ID: id}, nil
}

func short(oid string) string {
	if len(oid) > 12 {
		return oid[:12]
	}
	return oid
}

// printable makes text that came from other people safe for a terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}
