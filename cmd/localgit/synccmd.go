package main

import (
	"context"
	"errors"
	"fmt"
	"os/signal"
	"syscall"
	"time"

	"github.com/btw02/localgit/internal/node"
)

func cmdSync(args []string) error {
	const usage = "[--peer HOST:PORT]... [--no-discover] [--wait 2s] [--peer-key KEY]... [--key PATH]"
	fs := newFlags("sync", usage)
	key := fs.String("key", "", "private key file")
	noDiscover := fs.Bool("no-discover", false, "do not look for peers over mDNS")
	wait := fs.Duration("wait", 2*time.Second, "how long to look for peers over mDNS")
	var peers, peerKeys stringList
	fs.Var(&peers, "peer", "peer address host:port (repeatable)")
	fs.Var(&peerKeys, "peer-key", "trust this public key as a peer's host key instead of the policy's keys (needed before the first sync)")
	if _, err := parse(fs, usage, args, 0, 0); err != nil {
		return err
	}
	hostKeys, err := parseKeys(peerKeys)
	if err != nil {
		return err
	}
	n, err := openNode(*key)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	targets := staticPeers(peers)
	if !*noDiscover {
		found, err := n.Discover(ctx, *wait)
		if err != nil {
			return err
		}
		targets = append(targets, found...)
	}
	rep, results, err := n.Sync(ctx, targets, hostKeys)
	printResults(results)
	if err != nil {
		return err
	}
	fmt.Print(rep)
	ok := 0
	for _, r := range results {
		if r.Err == nil {
			ok++
		}
	}
	if ok == 0 {
		if len(targets) == 0 {
			return errors.New("no peers found (use --peer HOST:PORT if mDNS is blocked on your network)")
		}
		return errors.New("no peer could be reached")
	}
	return nil
}

func cmdServe(args []string) error {
	const usage = "[--listen ADDR] [--interval 30s] [--no-mdns] [--peer HOST:PORT]... [--key PATH]"
	fs := newFlags("serve", usage)
	key := fs.String("key", "", "private key file")
	listen := fs.String("listen", "", "address to listen on (default :7420, or a random port if that is taken)")
	interval := fs.Duration("interval", 30*time.Second, "time between syncs")
	noMDNS := fs.Bool("no-mdns", false, "neither advertise nor look for peers over mDNS")
	var peers stringList
	fs.Var(&peers, "peer", "peer address host:port to sync with (repeatable)")
	if _, err := parse(fs, usage, args, 0, 0); err != nil {
		return err
	}
	n, err := openNode(*key)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return n.Serve(ctx, node.ServeOptions{Listen: *listen, Interval: *interval, NoMDNS: *noMDNS, Peers: peers})
}
