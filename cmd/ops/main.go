// ops is a loopback-only preview build. It never listens on a public interface.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"openaige.dev/ops/internal/owner"
	"openaige.dev/ops/internal/panel"
	"openaige.dev/ops/internal/platform"
	"openaige.dev/ops/internal/release"
	"openaige.dev/ops/internal/sqlite"
	"openaige.dev/ops/internal/state"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	home := flag.String("state", "", "absolute path of a new private OPS state directory")
	create := flag.Bool("initialize", false, "create a NEW directory; read a randomly chosen owner password from stdin")
	user := flag.String("owner", "open", "new account name when initializing")
	sshLocal := flag.String("terminal", "", "explicit private, pinned local SSH configuration (off by default)")
	fwPath := flag.String("firewall-socket", "", "explicitly provisioned owner-only broker socket (off by default)")
	fwPID := flag.Int("firewall-pid", 0, "exact owner-authorized broker PID")
	fwUID := flag.Int("firewall-uid", -1, "exact owner-authorized broker UID")
	routes := flag.String("routes", "", "private allowlist of per-site local application peers (optional)")
	issuerPath := flag.String("issuer-socket", "", "optional pinned local issuer socket (off by default)")
	issuerPID := flag.Int("issuer-pid", 0, "issuer process PID")
	issuerUID := flag.Int("issuer-uid", -1, "issuer process UID")
	workspacePath := flag.String("workspace-socket", "", "optional private /workspace/ inbound socket")
	workspaceHost := flag.String("workspace-host", "", "exact TLS hostname of the existing owner gateway")
	workspacePID := flag.Int("workspace-pid", 0, "pinned PID of the existing owner gateway")
	workspaceUID := flag.Int("workspace-uid", -1, "pinned non-root owner gateway UID")
	tour := flag.Bool("workspace-tour-control", false, "opt in to local operator control of one short read-only tour; default off")
	version := flag.Bool("version", false, "print the OpenAIGE OPS release version")
	flag.Parse()
	if *version && flag.NFlag() == 1 && flag.NArg() == 0 {
		fmt.Printf("OpenAIGE OPS %s\n", release.Tag)
		return
	}
	if *version {
		log.Fatal("-version must be used alone")
	}
	mounted := *workspacePath != "" || *workspaceHost != "" || *workspacePID != 0 || *workspaceUID != -1
	if *tour && (!mounted || *sshLocal != "" || *fwPath != "" || *routes != "" || *issuerPath != "" || *fwUID != -1 || *fwPID != 0 || *issuerPID != 0 || *issuerUID != -1) {
		log.Fatal("tour control requires an isolated, executor-free workspace")
	}
	if mounted && (*workspacePath == "" || *workspaceHost == "" || *workspacePID <= 1 || *workspaceUID <= 0 || *create) {
		log.Fatal("incomplete workspace configuration")
	}
	if !filepath.IsAbs(*home) || flag.NArg() != 0 {
		log.Fatal("provide -state with an absolute path")
	}
	if _, e := sqlite.Probe(context.Background()); e != nil {
		log.Fatal(e)
	}
	if *create {
		reader := bufio.NewReader(os.Stdin)
		raw, e := reader.ReadString('\n')
		if e != nil {
			log.Fatal("provide one terminated password line on standard input")
		}
		data, e := owner.NewCredential(*user, strings.TrimRight(raw, "\r\n"))
		if e != nil {
			log.Fatal(e)
		}
		if e = state.Init(*home, data); e != nil {
			log.Fatal(e)
		}
		return
	}
	db, e := state.Open(*home)
	if e != nil {
		log.Fatal(e)
	}
	defer db.Close()
	admin, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		log.Fatal(e)
	}
	preview, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		log.Fatal(e)
	}
	_, port, _ := net.SplitHostPort(preview.Addr().String())
	_, adminPort, e := net.SplitHostPort(admin.Addr().String())
	if e != nil {
		log.Fatal(e)
	}
	host := managementHost(adminPort)
	handler, e := panel.New(db, host, port)
	if e != nil {
		log.Fatal(e)
	}
	if *routes != "" {
		registry, err := platform.LoadRegistry(*routes)
		if err != nil {
			log.Fatal(err)
		}
		handler.EnableRegistry(registry)
	}
	if *sshLocal != "" {
		cfg, err := platform.ReadTerminal(*sshLocal)
		if err != nil {
			log.Fatal(err)
		}
		handler.EnableTerminal(cfg)
	}
	if *fwPath != "" {
		if e := handler.EnableFirewall(platform.LocalPeer{Path: *fwPath, PID: *fwPID, UID: *fwUID}); e != nil {
			log.Fatal(e)
		}
	}
	if *issuerPath != "" {
		if e := handler.EnableIssuer(platform.LocalPeer{Path: *issuerPath, PID: *issuerPID, UID: *issuerUID}); e != nil {
			log.Print("TLS: unavailable pinned issuer. New orders disabled; existing verified certificates remain usable")
		}
	}
	defer handler.Close()
	control := panel.Server(handler)
	public := panel.Server(http.HandlerFunc(handler.Preview))
	stop, release := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer release()
	daily := make(chan struct{})
	scheduled := make(chan struct{})
	go func() { defer close(scheduled); handler.RenewCertificates(stop) }()
	errors := make(chan error, 4)
	var work *http.Server
	if mounted {
		var bridge net.Listener
		work, bridge, e = handler.Workspace(*workspaceHost, platform.LocalPeer{Path: *workspacePath, PID: *workspacePID, UID: *workspaceUID})
		if e != nil {
			log.Fatal(e)
		}
		if *tour {
			if err := handler.EnableTour(stop, *workspacePath); err != nil {
				bridge.Close()
				log.Fatal(err)
			}
		}
		go func() { errors <- work.Serve(bridge) }()
	}
	var secure *http.Server
	var tlsAddr string
	if *issuerPath != "" {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			log.Fatal(err)
		}
		tlsAddr = ln.Addr().String()
		secure = handler.SecurePreview()
		go func() { errors <- secure.ServeTLS(ln, "", "") }()
	}
	go func() { errors <- public.Serve(preview) }()
	go func() { errors <- control.Serve(admin) }()
	go func() { defer close(daily); handler.DailyTasks(stop) }()
	fmt.Printf("OPS http://%s\n", host)
	if secure != nil {
		fmt.Printf("TLS preview %s\n", tlsAddr)
	}
	select {
	case <-stop.Done():
	case e := <-errors:
		log.Print(e)
	}
	release()
	<-scheduled
	<-daily
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if work != nil {
		work.Shutdown(ctx)
	}
	control.Shutdown(ctx)
	public.Shutdown(ctx)
	if secure != nil {
		secure.Shutdown(ctx)
	}
}

// Use a distinct host-only cookie namespace every launch. The nested domain
// cannot be a site ID at the separate <site>.localhost preview origin.
func managementHost(port string) string {
	var entropy [16]byte
	rand.Read(entropy[:])
	return net.JoinHostPort("ops-"+hex.EncodeToString(entropy[:])+".admin.localhost", port)
}
