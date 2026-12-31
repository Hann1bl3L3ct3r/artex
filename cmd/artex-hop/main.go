// Command artex-hop is the forwarder of package hop as a program: the
// operator copies it to the host the engagement's traffic is to leave from.
//
// It is run twice. Once by hand, to make the identity of the hop and print the
// address the installation is given:
//
//	artex-hop -init -state /var/lib/artex-hop -advertise hop.example.net:8443
//
// and then as a service, with the scope of the engagement:
//
//	artex-hop -state /var/lib/artex-hop -listen :8443 \
//	    -allow 203.0.113.0/24 -allow '*.example.com'
//
// The first prints a token and is therefore not what a service manager should
// run: its output would end up in a log.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/hop"
	"github.com/Autumn-27/artex/hoplink"
)

// version is set at build time.
var version = "dev"

const (
	exitOK = iota
	exitFailed
	exitUsage
)

type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("artex-hop", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		state       = fs.String("state", "", "directory that holds the identity of this hop (required)")
		initMode    = fs.Bool("init", false, "make the identity, print the address the installation is given, and exit")
		newToken    = fs.Bool("new-token", false, "with -init: replace the token of an identity that is already there")
		advertise   = fs.String("advertise", "", "with -init: where the installation reaches this hop, as HOST:PORT")
		listen      = fs.String("listen", ":8443", "address to listen on")
		auditPath   = fs.String("audit", "", "file the record of tunnels is appended to (default: audit.jsonl in the state directory)")
		allowFile   = fs.String("allow-file", "", "file with one scope entry on a line; empty lines and lines that start with # are skipped")
		maxTunnels  = fs.Int("max-tunnels", hop.DefaultMaxTunnels, "tunnels open at one time")
		idle        = fs.Duration("idle", hop.DefaultIdle, "how long a tunnel may carry nothing before it is closed")
		dialTimeout = fs.Duration("dial-timeout", hop.DefaultDialTimeout, "how long a connection to a target may take")
		verbose     = fs.Bool("verbose", false, "also log what every open port sees, such as handshakes that fail")
		showVersion = fs.Bool("version", false, "print the version and exit")
	)
	var allow listFlag
	fs.Var(&allow, "allow", "a destination the hop may send to: an address, a range such as 203.0.113.0/24, a name, or *.name for every name below one; may be given more than once")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return exitOK
	}
	usage := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "artex-hop: "+format+"\n", a...)
		return exitUsage
	}
	if fs.NArg() > 0 {
		return usage("unexpected argument %q", fs.Arg(0))
	}
	if strings.TrimSpace(*state) == "" {
		return usage("-state is required: the directory that holds the identity of this hop")
	}

	if *initMode {
		if err := initIdentity(*state, *advertise, *newToken, stdout); err != nil {
			fmt.Fprintf(stderr, "artex-hop: %v\n", err)
			return exitFailed
		}
		return exitOK
	}
	if *newToken || *advertise != "" {
		return usage("-new-token and -advertise belong to -init")
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: level}))

	entries := append([]string(nil), allow...)
	if *allowFile != "" {
		fromFile, err := readScopeFile(*allowFile)
		if err != nil {
			return usage("%v", err)
		}
		entries = append(entries, fromFile...)
	}
	scope, err := hop.ParseScope(entries)
	if err != nil {
		return usage("%v", err)
	}
	id, err := hop.Load(*state)
	if errors.Is(err, hop.ErrNoIdentity) {
		return usage("%s holds no identity yet: run once with -init and -advertise HOST:PORT", *state)
	}
	if err != nil {
		fmt.Fprintf(stderr, "artex-hop: %v\n", err)
		return exitFailed
	}
	recordPath := *auditPath
	if recordPath == "" {
		recordPath = filepath.Join(*state, "audit.jsonl")
	}
	audit, err := hop.OpenAudit(recordPath)
	if err != nil {
		fmt.Fprintf(stderr, "artex-hop: the record cannot be opened: %v\n", err)
		return exitFailed
	}
	defer audit.Close()

	srv, err := hop.New(hop.Config{
		Identity:    id,
		Scope:       scope,
		Audit:       audit,
		Log:         log,
		MaxTunnels:  *maxTunnels,
		Idle:        *idle,
		DialTimeout: *dialTimeout,
	})
	if err != nil {
		fmt.Fprintf(stderr, "artex-hop: %v\n", err)
		return exitFailed
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(stderr, "artex-hop: %v\n", err)
		return exitFailed
	}
	log.Info("the hop is listening", "listen", ln.Addr().String(), "pin", id.Pin.String(), "scope", scope.Entries(), "record", recordPath)

	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	select {
	case err := <-served:
		if err != nil {
			log.Error("the hop stopped", "error", err.Error())
			return exitFailed
		}
	case <-ctx.Done():
		_ = srv.Close()
		<-served
		log.Info("the hop stopped")
	}
	return exitOK
}

// initIdentity makes the identity, or a new token for one that is there, and
// prints the address. It is the only place a token is ever shown.
func initIdentity(state, advertise string, newToken bool, stdout io.Writer) error {
	host, port, err := net.SplitHostPort(advertise)
	if n, perr := strconv.ParseUint(port, 10, 16); err != nil || perr != nil || n == 0 || host == "" {
		return errors.New("-init needs -advertise HOST:PORT: the address of the hop is written with it")
	}
	id, err := hop.Load(state)
	var token string
	switch {
	case errors.Is(err, hop.ErrNoIdentity):
		if id, token, err = hop.Create(state); err != nil {
			return err
		}
	case err != nil:
		return err
	case newToken:
		if token, err = hop.NewToken(state); err != nil {
			return err
		}
	default:
		fmt.Fprintf(stdout, "This hop has an identity. Its pin is %s.\n", id.Pin)
		fmt.Fprintln(stdout, "The token was shown when the identity was made and is kept nowhere.")
		fmt.Fprintln(stdout, "Run again with -new-token to replace it; the address then changes and the old one stops working.")
		return nil
	}
	fmt.Fprintln(stdout, "Address of this hop. It holds the token, which is shown this once:")
	fmt.Fprintln(stdout)
	fmt.Fprintln(stdout, hoplink.Address(net.JoinHostPort(host, port), token, id.Pin))
	return nil
}

func readScopeFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("the scope file cannot be read: %w", err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("the scope file cannot be read: %w", err)
	}
	return out, nil
}
