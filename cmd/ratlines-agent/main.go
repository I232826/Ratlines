// Command ratlines-agent is the node daemon: it loads this device's
// identity, joins the mesh, and keeps its WireGuard configuration in
// sync with the role-scoped view of the network it receives from the
// coordination layer. See ARCHITECTURE.md.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // lending hours are in the owner's zone, also where the system has no zone files

	"github.com/I232826/Ratlines/pkg/agent"
	"github.com/I232826/Ratlines/pkg/agentapi"
	"github.com/I232826/Ratlines/pkg/aiproxy"
	"github.com/I232826/Ratlines/pkg/blobstore"
	"github.com/I232826/Ratlines/pkg/cert"
	"github.com/I232826/Ratlines/pkg/coord"
	"github.com/I232826/Ratlines/pkg/energy"
	"github.com/I232826/Ratlines/pkg/identity"
	"github.com/I232826/Ratlines/pkg/mesh"
	"github.com/I232826/Ratlines/pkg/netmark"
	"github.com/I232826/Ratlines/pkg/node"
	"github.com/I232826/Ratlines/pkg/p2p"
	"github.com/I232826/Ratlines/pkg/pair"
	"github.com/I232826/Ratlines/pkg/playsession"
	"github.com/I232826/Ratlines/pkg/rali"
	"github.com/I232826/Ratlines/pkg/relay"
	"github.com/I232826/Ratlines/pkg/sandbox"
	"github.com/I232826/Ratlines/pkg/secretfile"
	"github.com/I232826/Ratlines/pkg/tpmkey"
	"github.com/I232826/Ratlines/pkg/update"
)

// Version is set at build time (-ldflags "-X main.Version=…").
var Version = "0.1.0-dev"

func main() {
	switch filepath.Base(os.Args[0]) {
	case "rali": // the short command, as a link to this binary
		rali.Main()
		return
	case "ratlines-play": // inside the play image (agent.PlaySetup)
		playsession.Main(os.Args[1:])
		return
	}
	var (
		name         = flag.String("name", "", "this device's name in the network (required)")
		iface        = flag.String("iface", "rat0", "WireGuard interface to manage")
		wgMode       = flag.String("wg", "auto", "WireGuard implementation: auto (kernel, else wireguard-go), kernel, or userspace")
		port         = flag.Int("port", 0, "UDP port for WireGuard to listen on (0 = this device's own random port, picked once and kept in the state dir)")
		stateDir     = flag.String("state-dir", "", "directory holding this device's identity (default: user config dir)")
		statePath    = flag.String("state-file", "", "path to a static network state JSON file")
		server       = flag.String("coordinator", "", "base URL of a central coordinator, e.g. http://coord:8080")
		token        = flag.String("token", "", "bearer token for the coordinator")
		certFile     = flag.String("cert", "", "device certificate for signing coordinator requests (default: device.cert in the state dir, if present)")
		p2pConf      = flag.String("p2p-config", "", "path to a p2p config file, for decentralized mode")
		genKey       = flag.Bool("gen-network-key", false, "print a fresh p2p network key and exit")
		advertise    = flag.String("advertise", "", "host:port other nodes should use to reach this one")
		cidr         = flag.Int("cidr", 24, "prefix length for this device's mesh address")
		interval     = flag.Duration("sync-interval", 15*time.Second, "how often to re-sync network state")
		showKey      = flag.Bool("show-key", false, "print this device's public key and exit")
		panicNow     = flag.Bool("panic", false, "DURESS: revoke this device network-wide and destroy its keys (irreversible; the device must be re-enrolled)")
		quarant      = flag.String("quarantine", "", "cut off the named device until restored (needs admin/revoke rights)")
		restoreD     = flag.String("restore", "", "lift the named device's quarantine (needs admin/revoke rights)")
		useRelay     = flag.Bool("relay", true, "fall back to relaying WireGuard through the coordinator (or, in decentralized mode, through libp2p) for peers that can't be reached directly")
		enrollURL    = flag.String("enroll", "", "enroll this device by signing in with GitHub/Google/Microsoft at this enrollment server (with -name; optional -for-roles)")
		storeDir     = flag.String("storage-dir", "", "make this device a cloud storage node, keeping encrypted chunks in this directory")
		storeAddr    = flag.String("storage-listen", "", "address the storage node listens on; use this device's mesh IP, e.g. 10.44.0.5:7070")
		ctlSocket    = flag.String("control-socket", "", "where the agent serves its local control API, for the desktop app and -chat/-panic (default: agent.sock in the state dir)")
		ctlOwner     = flag.String("control-owner", "", "user (name or uid) who may use the control socket; the agent runs as root, the desktop app as you")
		btSpec       = flag.String("bluetooth", "auto", "gossip network state over Bluetooth when IP is down (decentralized mode): auto (if an adapter is up), off, or an adapter like hci0")
		shareGW      = flag.Bool("share", true, "forward the netshares (host, port, subnet) the policy routes through this device; -share=false refuses all")
		allowExit    = flag.Bool("allow-exit", false, "consent to being an exit: forward allowed devices' internet traffic through this device's connection (off: an admin can't make you one)")
		useExit      = flag.String("exit", "", "send this device's internet traffic through the named exit share")
		energyCfg    = flag.String("energy", "", "measure this machine's power and keep upkeep statements, with the settings in this JSON file (price per kWh, meter: shelly/tasmota/fritz/ipmi/nut/command/estimate, wear, split)")
		apCancel     = flag.Bool("autopanic-cancel", false, "tell the running agent all is well: stops autopanic countdowns")
		apStatus     = flag.Bool("autopanic", false, "show this device's autopanic settings and any countdowns")
		resList      = flag.Bool("resources", false, "list the exclusive resources (a shared gaming PC…) you can book, who has them, and the bookings")
		resBook      = flag.String("book", "", "book an exclusive resource: NAME or NAME:MINUTES (default 60), now or -at")
		resAt        = flag.String("at", "", "with -book: start at \"YYYY-MM-DD HH:MM\" local time")
		resFree      = flag.String("release", "", "release a booking (its ID)")
		pairDev      = flag.Bool("pair", false, "add a device to your identity (on your main device): shows a QR code to scan with it")
		joinCode     = flag.String("join", "", "join your identity with the code from your main device (-pair there): sets this machine up as the service; -name (default: its hostname)")
		tpmMode      = flag.String("tpm", "auto", "seal this device's key files with a key held by the TPM: auto (if /dev/tpmrm0 is usable), on, off")
		lostDev      = flag.String("lost", "", "report one of your other devices lost or stolen: it's cut off at once, wipes its keys, and reports where it is")
		reportTo     = flag.String("report-to", "", "with -lost: also report to these addresses of yours (a device running -beacon-sink), comma-separated")
		reportDNS    = flag.String("report-dns", "", "with -lost: the DNS fallback, domains whose DNS server is your -beacon-dns (domain, or domain@host:53)")
		onionServe   = flag.String("onion-serve", "", "offer local services as hidden services: name=127.0.0.1:8080[@hops], several separated by ';' (hops: 3, or 1 for low latency)")
		onionConnect = flag.String("onion-connect", "", "reach hidden services through local ports: ADDRESS=127.0.0.1:9000[@hops], several separated by ';'")
		beaconSink   = flag.String("beacon-sink", "", "take lost devices' reports on this address (HTTP) and relay them to the coordinator")
		beaconDNS    = flag.String("beacon-dns", "", "take lost devices' reports over DNS on this UDP address (e.g. :53), for -beacon-domain")
		beaconDomain = flag.String("beacon-domain", "", "the domain -beacon-dns answers for (delegate it to this machine)")
		foundDev     = flag.String("found", "", "on the device holding your identity: take a device out of lost mode (comma-separated), e.g. after two reported each other")
		lostReports  = flag.String("lost-reports", "", "show where a lost device reported from (opened with your identity on the main device)")
		backupTo     = flag.String("backup", "", "save the identity this device carries to this file (e.g. on a USB drive); RATLINES_PASSPHRASE or a prompt locks it")
		showVersion  = flag.Bool("version", false, "print the version and exit")
		startNet     = flag.Bool("start-network", false, "make a new network (no coordinator) with this device as its first (with -name and -owner-name)")
		acceptInvite = flag.String("accept-invite", "", "join with a friend's invite code: this device makes your own identity and gets it certified (with -name)")
		restoreFrom  = flag.String("restore-backup", "", "bring your identity onto this device from a backup file (with -name)")
		pairRoles    = flag.String("pair-roles", "", "with -pair or -join: roles for the device, comma-separated (default: what it asks for)")
		jobExit      = flag.String("job-exit", "", "open a way out through this device for one of your jobs on another host: prints its config (needs -allow-exit on the running agent)")
		jobClose     = flag.String("close-job-exit", "", "close a job exit (its name)")
		jobAttach    = flag.String("attach-job", "", "(host, root) give the network namespace at this path the job exit in -job-config: its only way out")
		jobConfig    = flag.String("job-config", "", "with -attach-job: the job exit config (JSON from -job-exit)")
		alsoJoin     = flag.String("also-join", "", "join another network with this invite, as the same person, as its own service next to this one (root; -state-dir: the first network's, default /var/lib/ratlines)")
		alsoStart    = flag.Bool("also-start", false, "start another network, to share with people, as the same person, as its own service next to this one (root)")
		addNetwork   = flag.String("add-network", "", "(the agent's own) make the network prepared in this folder one of this machine's, as its own service")
		serviceMode  = flag.Bool("service", false, "run as the packaged system service, with the settings -setup wrote (/var/lib/ratlines/service.json)")
		nearbyMode   = flag.Bool("nearby", false, "be added to your devices by one nearby, no code: it announces this machine on the local network (-json: events for the app)")
		nearbyJSON   = flag.Bool("json", false, "with -nearby: one JSON line per event")
		removeAll    = flag.Bool("remove", false, "take this machine out of all its networks and delete what Ratlines keeps here (root); then remove the package")
		setupHow     = flag.String("setup", "", "set this machine up as a system service (root): start (a new network), invite CODE, or join CODE (from another of your devices); with -name, -owner-name, -public ADDRESS, -for-user USER")
		publicAddr   = flag.String("public", "", "with -setup: this machine is a meeting point, reachable at this address (its router forwards port 4001, TCP and UDP)")
		forUser      = flag.String("for-user", "", "with -setup: who uses the app on this machine (default: who asked)")
		leaveNet     = flag.String("leave-network", "", "leave one of this machine's further networks (b, c, …; root): it revokes itself there and its service goes")
		meetingAt    = flag.String("meeting-point", "", "with -accept-invite, -also-join or -join: also try the network's meeting points at this address (host:port), when the invite's are out of date")
		identityFrom = flag.String("identity-from", "", "with -accept-invite: join as the person whose identity this state directory carries (another network of yours), not as someone new")
		localRange   = flag.String("local-range", "", "this network's own address range on this device, e.g. 10.101.0.0/16, when the device is in another network using the same addresses (10.44.0.0/16) too")
		sbUser       = flag.String("sandbox-user", "", "run others' granted jobs here, in rootless containers as this dedicated account (see COMPUTE.md)")
		sbPodman     = flag.String("sandbox-podman", "podman", "with -sandbox-user: the podman binary")
		offerComp    = flag.String("offer-compute", "", "offer compute: JSON {cpus, memory_mb, max_minutes, gpu, concurrent, images}, or off; grant it with -grant @compute")
		runOn        = flag.String("run", "", "run a job on this host (a device name): -image IMAGE [-egress] [-gpu] [-minutes N] -- command…")
		runImage     = flag.String("image", "", "with -run: the container image")
		runEgress    = flag.Bool("egress", false, "with -run: give the job internet, through this device's own line")
		runGPU       = flag.Bool("gpu", false, "with -run: the host's GPU")
		runMins      = flag.Int("minutes", 0, "with -run: how long at most (default: the host's limit)")
		jobsList     = flag.Bool("jobs", false, "list your jobs on all hosts")
		jobLogs      = flag.String("job-logs", "", "a job's output: HOST/ID")
		jobStop      = flag.String("stop-job", "", "stop a job: HOST/ID")
		aiCfg        = flag.String("ai", "", "share this machine's AI endpoint fairly: a JSON file {listen, upstream, concurrent, requests_per_day}; offer the listen address as a share")
		zkPut        = flag.String("zk-put", "", "store a file in the zero-knowledge cloud: encrypted here, coded k-of-n over the storage nodes")
		zkGet        = flag.String("zk-get", "", "fetch a file from the zero-knowledge cloud (to -o, or stdout)")
		zkOut        = flag.String("o", "", "with -zk-get: write to this file")
		zkName       = flag.String("zk-name", "", "with -zk-put: the name to store it under (default: the file's base name)")
		zkLs         = flag.Bool("zk-ls", false, "list your files in the zero-knowledge cloud")
		zkRm         = flag.String("zk-rm", "", "delete a file from the zero-knowledge cloud")
		zkCheck      = flag.Bool("zk-check", false, "challenge every storage node to prove it still holds its pieces, and rebuild lost ones")
		zkNodes      = flag.String("zk-nodes", os.Getenv("RATLINES_STORAGE_NODES"), "storage nodes for the zero-knowledge cloud, comma-separated URLs (env RATLINES_STORAGE_NODES)")
		zkK          = flag.Int("zk-k", 3, "pieces needed to rebuild (k)")
		zkM          = flag.Int("zk-m", 2, "extra pieces: how many nodes may vanish (n-k)")
		offList      = flag.Bool("offers", false, "list what this machine offers, its grants and their use")
		offAdd       = flag.String("add-offer", "", "offer a share from this machine: a netshare as JSON, e.g. '{\"name\":\"jellyfin\",\"kind\":\"port\",\"target\":\"192.168.1.20\",\"ports\":[\"8096/tcp\"]}'")
		offDel       = flag.String("remove-offer", "", "stop offering a share (and drop its grants)")
		grShare      = flag.String("grant", "", "grant an offered share (its name) -to someone")
		grTo         = flag.String("to", "", "with -grant: owner IDs (user:…), device:NAME or roles, comma-separated")
		grQuota      = flag.Int64("quota-mb", 0, "with -grant: megabytes per -period (0: no quota)")
		grPeriod     = flag.String("period", "month", "with -grant: day or month")
		grExpires    = flag.Duration("expires", 0, "with -grant: how long it lasts (e.g. 720h; 0: until revoked)")
		grRevoke     = flag.String("revoke-grant", "", "revoke a grant (its ID)")
		resOffer     = flag.String("offer", "", "on/off: offer this machine (an exclusive resource) to others while nobody is at it")
		invCmd       = flag.Bool("inventory", false, "the network's inventory: -inventory list [WORDS] | show ID | add [NAME key=value...] | edit ID | set ID key=value... | rm ID")
		chatCmd      = flag.Bool("chat", false, "talk to the running agent's chat: -chat rooms | read ROOM | post ROOM TEXT | delete ROOM ID | room ROOM [DESC]")

		genSigningKey = flag.Bool("gen-signing-key", false, "print this device's signing public key (creating one if needed) and exit")
		signCert      = flag.Bool("sign-cert", false, "sign a device certificate (owner operation)")
		genOwnerKey   = flag.Bool("gen-owner-key", false, "make this device the main device: print its owner public key (creating one if needed) and exit; the network's anchor then certifies it with -sign-owner-cert")
		signOwnerCert = flag.Bool("sign-owner-cert", false, "certify an owner key with this (anchor) device's signing key: -for-key OWNERKEY -for-owner ID -for-owner-name NAME -for-roles ROLES; prints owner.cert")
		forName       = flag.String("for-name", "", "device name to certify (with -sign-cert)")
		forKey        = flag.String("for-key", "", "WireGuard public key to certify (with -sign-cert)")
		forSigningKey = flag.String("for-signing-key", "", "device's signing public key to certify (with -sign-cert)")
		forRoles      = flag.String("for-roles", "", "comma-separated roles to certify (with -sign-cert)")
		certExpiry    = flag.Duration("cert-expiry", 0, "certificate lifetime (0 = no expiry, with -sign-cert)")
		forOwner      = flag.String("for-owner", "", "owner ID to put in the certificate (with -sign-cert): \"user:<key>\" from -gen-user-key")
		forOwnerName  = flag.String("for-owner-name", "", "the owner's username (with -sign-cert); a pseudonym, not a real name")
		genUserKey    = flag.Bool("gen-user-key", false, "print this person's owner ID and user number (creating a user key in the state dir if needed)")
		ownerName     = flag.String("owner-name", "", "with -start-network or -enroll: your name in the network (a pseudonym)")
		renewCert     = flag.String("renew-cert", "", "path to an existing device cert to renew (owner operation)")
	)
	flag.Parse()
	if *serviceMode {
		if err := applyService(name, stateDir, server, p2pConf, ctlSocket, ctlOwner, advertise, port); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	// A short code may come in several words, unquoted.
	setupArg := strings.Join(flag.Args(), " ")
	if *joinCode != "" && flag.NArg() > 0 && pair.LooksShort(*joinCode+" x") {
		*joinCode += " " + strings.Join(flag.Args(), " ")
	}
	// On a machine with the package, joining is setting it up as the
	// service (with sudo when it isn't root): not a copy in the user's
	// folder that no service runs.
	if *joinCode != "" && *stateDir == "" && *setupHow == "" && packaged() {
		*setupHow = "join"
		if os.Geteuid() != 0 {
			args := []string{os.Args[0], "-setup", "join"}
			if *name != "" {
				args = append(args, "-name", *name)
			}
			if *meetingAt != "" {
				args = append(args, "-meeting-point", *meetingAt)
			}
			os.Exit(asRoot(append(args, *joinCode)))
		}
		setupArg = *joinCode
	}
	if *nearbyMode {
		if err := runNearby(*name, *nearbyJSON); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *removeAll {
		if err := runRemove(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *setupHow != "" {
		if err := runSetup(*setupHow, setupArg, *name, *ownerName, *publicAddr, *forUser, *meetingAt); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))

	if *showVersion {
		fmt.Println("ratlines", Version)
		return
	}
	if *genKey {
		key, err := p2p.GeneratePSK()
		if err != nil {
			fatal(logger, err)
		}
		fmt.Println(key)
		return
	}

	dir, err := resolveStateDir(*stateDir)
	if err == nil && *sbUser == "" {
		*sbUser = agent.SavedSandboxUser(dir) // set up from the app (PlaySetup)
	}
	if err != nil {
		fatal(logger, err)
	}

	if err := setupTPM(*tpmMode, dir, logger); err != nil {
		fatal(logger, err)
	}

	// A lost device does nothing but report where it is.
	if agent.IsLost(dir) {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		if err := agent.RunBeacon(ctx, dir, logger); err != nil {
			fatal(logger, err)
		}
		return
	}

	if *lostDev != "" || *foundDev != "" || *lostReports != "" {
		if err := runLostCLI(clientSocket(dir, *ctlSocket), *lostDev, *foundDev, *lostReports, splitList(*reportTo), splitList(*reportDNS)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *backupTo != "" {
		if err := runBackup(clientSocket(dir, *ctlSocket), *backupTo); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *startNet {
		if err := runStartNetwork(*name, *ownerName, dir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *leaveNet != "" {
		base := *stateDir
		if base == "" {
			base = "/var/lib/ratlines"
		}
		if err := runLeaveNetwork(*leaveNet, base); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *alsoJoin != "" {
		base := *stateDir
		if base == "" {
			base = "/var/lib/ratlines"
		}
		if err := runAlsoJoin(withMeetingPoint(*alsoJoin, *meetingAt), *name, base, *ctlOwner); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *alsoStart || *addNetwork != "" {
		base := *stateDir
		if base == "" {
			base = "/var/lib/ratlines"
		}
		err := error(nil)
		if *alsoStart {
			err = runAlsoStart(*name, base, *ctlOwner)
		} else {
			err = runAddNetwork(*addNetwork, *name, base, *ctlOwner)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *acceptInvite != "" {
		if err := runAcceptInvite(withMeetingPoint(*acceptInvite, *meetingAt), *name, dir, *identityFrom); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *restoreFrom != "" {
		if err := runRestore(*restoreFrom, *name, dir); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *pairDev || *joinCode != "" {
		var rs []string
		for _, r := range strings.Split(*pairRoles, ",") {
			if r = strings.TrimSpace(r); r != "" {
				rs = append(rs, r)
			}
		}
		var err error
		if *pairDev {
			err = runPair(clientSocket(dir, *ctlSocket), rs)
		} else {
			err = runJoin(withMeetingPoint(*joinCode, *meetingAt), *name, dir, rs)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *offerComp != "" || *runOn != "" || *jobsList || *jobLogs != "" || *jobStop != "" {
		if err := runJobsCLI(clientSocket(dir, *ctlSocket), jobsCLI{offer: *offerComp, host: *runOn, image: *runImage, egress: *runEgress,
			gpu: *runGPU, minutes: *runMins, cmd: flag.Args(), list: *jobsList, logs: *jobLogs, stop: *jobStop}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *jobExit != "" || *jobClose != "" || *jobAttach != "" {
		if err := runJobNetCLI(clientSocket(dir, *ctlSocket), *jobExit, *jobClose, *jobAttach, *jobConfig); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *zkPut != "" || *zkGet != "" || *zkLs || *zkRm != "" || *zkCheck {
		if err := runZK(dir, zkCLI{put: *zkPut, name: *zkName, get: *zkGet, out: *zkOut, ls: *zkLs, rm: *zkRm, check: *zkCheck,
			nodes: *zkNodes, k: *zkK, m: *zkM}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *offList || *offAdd != "" || *offDel != "" || *grShare != "" || *grRevoke != "" {
		if err := runOffersCLI(clientSocket(dir, *ctlSocket), offersCLI{list: *offList, add: *offAdd, remove: *offDel,
			grant: *grShare, to: *grTo, quotaMB: *grQuota, period: *grPeriod, expires: *grExpires, revoke: *grRevoke}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *resList || *resBook != "" || *resFree != "" || *resOffer != "" {
		if err := runResourcesCLI(clientSocket(dir, *ctlSocket), *resList, *resBook, *resAt, *resFree, *resOffer); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *apCancel || *apStatus {
		c := agentapi.Client(clientSocket(dir, *ctlSocket))
		var resp *http.Response
		if *apCancel {
			resp, err = c.Post("http://agent/autopanic/cancel", "application/json", nil)
		} else {
			resp, err = c.Get("http://agent/autopanic")
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "can't reach the running agent:", err)
			os.Exit(1)
		}
		defer resp.Body.Close()
		if err := agentapi.ReadError(resp); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if *apCancel {
			fmt.Println("autopanic: countdowns stopped, clocks reset")
		} else {
			io.Copy(os.Stdout, resp.Body)
			fmt.Println()
		}
		return
	}

	if *invCmd {
		if err := runInventory(clientSocket(dir, *ctlSocket), flag.Args()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *chatCmd {
		if err := runChat(clientSocket(dir, *ctlSocket), flag.Args()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *enrollURL != "" {
		if err := runEnroll(*enrollURL, *name, dir, *forRoles, *ownerName); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *panicNow || *quarant != "" || *restoreD != "" {
		err := runSafety(safetyOpts{coordinator: *server, certFile: *certFile, stateDir: dir, iface: *iface}, clientSocket(dir, *ctlSocket), *panicNow, *quarant, *restoreD, logger)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if *genUserKey {
		// A person's user key: separate from any device's keys, so all
		// their devices can name the same owner.
		ui, err := cert.LoadOrCreateSigningIdentity(filepath.Join(dir, "user"))
		if err != nil {
			fatal(logger, err)
		}
		id := cert.UserOwnerID(ui)
		fmt.Printf("user number: #%s\nowner ID:    %s\n", cert.OwnerNumber(id), id)
		return
	}

	if *genOwnerKey {
		k, err := cert.NewOwnerKey(dir)
		if err != nil {
			fatal(logger, err)
		}
		fmt.Println(k.PublicKeyHex())
		return
	}
	if *signOwnerCert {
		anchor, err := cert.LoadSigningIdentity(dir)
		if err != nil {
			fatal(logger, fmt.Errorf("load signing key: %w", err))
		}
		if err := cert.ValidOwnerName(*forOwnerName); err != nil {
			fatal(logger, err)
		}
		var rs []string
		for _, r := range strings.Split(*forRoles, ",") {
			if r = strings.TrimSpace(r); r != "" {
				rs = append(rs, r)
			}
		}
		oc, err := cert.SignOwnerCert(cert.Owner{ID: *forOwner, Name: *forOwnerName}, *forKey, rs, time.Time{}, anchor)
		if err != nil {
			fatal(logger, err)
		}
		raw, _ := json.MarshalIndent(oc, "", "  ")
		fmt.Println(string(raw))
		return
	}

	if *genSigningKey {
		si, err := cert.LoadOrCreateSigningIdentity(dir)
		if err != nil {
			fatal(logger, err)
		}
		fmt.Println(si.PublicKeyHex())
		return
	}

	id, err := identity.LoadOrCreate(dir)
	if err != nil {
		fatal(logger, fmt.Errorf("load identity: %w", err))
	}

	if *showKey {
		fmt.Println(id.PublicKey.String())
		return
	}

	if *signCert {
		if err := cert.ValidOwnerName(*forOwnerName); err != nil {
			fatal(logger, err)
		}
		runSignCert(logger, dir, *forName, *forKey, *forSigningKey, *forRoles, *certExpiry, cert.Owner{ID: *forOwner, Name: *forOwnerName})
		return
	}
	if *renewCert != "" {
		runRenewCert(logger, dir, *renewCert, *certExpiry)
		return
	}
	// Wiped (panic, autopanic) and not added again: nothing to run.
	if w, ok := agent.WipedState(dir); ok {
		logger.Error("this machine wiped its keys: add it again from one of your devices", "at", w.At, "reason", w.Reason)
		os.Exit(agent.ExitWiped)
	}
	agent.EnsureKeepRunning(logger)
	if agent.TryUpdate(dir, logger) {
		os.Exit(75)
	}
	// The certificate names the machine (it may have been renamed from
	// another of the owner's machines since the service was set up).
	if cp := *certFile; true {
		if cp == "" {
			cp = filepath.Join(dir, "device.cert")
		}
		if raw, err := os.ReadFile(cp); err == nil {
			var c cert.Certificate
			if json.Unmarshal(raw, &c) == nil && c.Name != "" && c.Name != *name {
				if *name != "" {
					logger.Info("named by its certificate", "name", c.Name, "was", *name)
				}
				*name = c.Name
			}
		}
	}
	if *name == "" {
		fatal(logger, fmt.Errorf("-name is required"))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Owner keys retired after lost devices: before any certificate is
	// checked.
	cert.LoadSuccessions(filepath.Join(dir, "successions.json"), nil)
	src, closeSrc, rt, err := agent.BuildSource(ctx, agent.SourceOptions{
		StatePath:   *statePath,
		Coordinator: *server,
		P2PConfig:   *p2pConf,
		Name:        *name,
		Token:       *token,
		CertFile:    *certFile,
		StateDir:    dir,
		Iface:       *iface,
		Advertise:   *advertise,
		Bluetooth:   *btSpec,
		ID:          id,
	}, logger)
	if err != nil {
		fatal(logger, err)
	}
	if closeSrc != nil {
		defer closeSrc()
	}

	wg, err := mesh.NewConfigurator()
	if err != nil {
		fatal(logger, fmt.Errorf("open wireguard control socket (needs CAP_NET_ADMIN): %w", err))
	}

	listenPort := *port
	if listenPort == 0 {
		if listenPort, err = agent.LoadOrCreateListenPort(dir); err != nil {
			fatal(logger, err)
		}
	}

	switch *wgMode {
	case mesh.ModeAuto, mesh.ModeKernel, mesh.ModeUserspace:
	default:
		fatal(logger, fmt.Errorf("-wg must be auto, kernel, or userspace, got %q", *wgMode))
	}
	link := mesh.NewLink(*iface)
	link.Mode = *wgMode
	var netMap *mesh.NetMap
	if *localRange != "" {
		lp, err := netip.ParsePrefix(*localRange)
		m := mesh.NetMap{Net: netip.MustParsePrefix(agent.MeshRange), Local: lp}
		if err != nil || !m.Valid() {
			fatal(logger, fmt.Errorf("-local-range: a /16 other than %s, like 10.101.0.0/16", agent.MeshRange))
		}
		netMap, link.Map = &m, &m
		*cidr = 16
	}

	if *useExit != "" {
		// The agent's own connections (coordinator, relay) bypass the exit.
		netmark.Set(mesh.ExitMark)
	}
	var gateway node.ShareGateway
	if *shareGW {
		gw := mesh.NewGateway(*iface)
		gw.AllowExit = *allowExit
		gw.ListenPort = listenPort
		gw.OpenPorts = []int{agent.OnionPort, agent.StoragePort, agent.BookingPort, agent.SiblingPort}
		if *sbUser != "" {
			gw.OpenPorts = append(gw.OpenPorts, agent.JobPort)
		}
		gateway = gw
	}
	var upkeep *agent.Upkeep
	var resources *agent.Resources
	var offers *agent.Offers
	onionCtl := &agent.Onion{Dir: dir, Logger: logger, Relaying: true}
	if err := onionCtl.LoadKey(); err != nil {
		fatal(logger, err)
	}
	n := node.New(node.Config{
		Map:      netMap,
		OnionKey: onionCtl.AnnouncedKey,
		Offers: func() *coord.Offers {
			if offers == nil {
				return nil
			}
			return offers.Current()
		},
		Presence: func() *coord.Presence {
			if resources == nil {
				return nil
			}
			return resources.Presence()
		},
		Upkeep: func() *energy.Statement {
			if upkeep == nil {
				return nil
			}
			st := upkeep.Statement()
			return &st
		},
		Gateway:           gateway,
		Exit:              *useExit,
		DeviceName:        *name,
		InterfaceName:     *iface,
		ListenPort:        listenPort,
		MeshCIDR:          *cidr,
		SyncInterval:      *interval,
		AdvertiseEndpoint: *advertise,
	}, id, src, link, wg, logger)
	defer n.Close()
	if rt != nil && rt.Node.MeetingPoint() {
		// A meeting point's public address changes now and then: its
		// WireGuard endpoint follows, and everyone hears at once.
		rt.Node.OnPublicAddr(func(ip netip.Addr) {
			ep := net.JoinHostPort(ip.String(), strconv.Itoa(listenPort))
			n.SetAdvertise(ep)
			rt.Gossip().SetEndpoint(ep)
			rt.Gossip().PublishSoon()
		})
	}

	if *useRelay {
		if tr := agent.RelayTransport(ctx, src, logger); tr != nil {
			fwd := relay.NewForwarder(listenPort, tr, n.IsPeer, logger)
			defer fwd.Close()
			n.SetRelay(fwd)
		}
	}

	if *storeDir != "" {
		if err := startStorageNode(ctx, *storeDir, *storeAddr, logger); err != nil {
			fatal(logger, err)
		}
	}

	api := agent.NewAPI(n, src, rt)
	// Devices that are switched off stay listed, as last seen.
	seen := agent.NewSeenBook(n, dir)
	go seen.Run(ctx)
	api.Seen, api.Forget = seen.All, seen.Forget
	machine := &agent.Machine{Dir: dir, CertPath: *certFile, P2PPath: *p2pConf, Owner: *ctlOwner, RunDir: filepath.Dir(controlSocket(dir, *ctlSocket)), N: n, Logger: logger,
		Exit: func() { logger.Info("restarting: the service starts the agent again"); os.Exit(75) }}
	releaseKey, _ := update.ReleaseKey() // none: it says so when asked
	machine.Updates = &agent.Updates{Source: update.Source{Key: releaseKey}, Release: Version}
	if machine.CertPath == "" {
		machine.CertPath = filepath.Join(dir, "device.cert")
	}
	if *localRange == "" {
		machine.Base = dir // the first network; further ones live in networks/<letter>
	} else {
		machine.Base = filepath.Dir(filepath.Dir(dir))
	}
	if rt != nil && *p2pConf != "" {
		api.Meeting = &agent.Meeting{ConfigPath: *p2pConf, Runtime: rt, Logger: logger}
	}
	var lostMode *agent.LostMode
	var lostCtl *agent.LostControl // lost mode, the owner's side (with a coordinator)
	var credits *agent.Credits
	api.AfterPanic = func() {
		if api.Mode == "p2p" {
			time.Sleep(agent.PanicSpreadTime) // let the self-revocation reach peers
		}
		logger.Warn("PANIC: revoked; wiping keys and shutting down")
		if *localRange == "" {
			// Out of this device's other networks too: the same person.
			agent.PanicElsewhere(filepath.Dir(controlSocket(dir, *ctlSocket)), logger)
		}
		agent.Wipe(dir, logger)
		agent.MarkWiped(dir, "panic")
		if err := link.Delete(); err != nil {
			logger.Warn("could not remove the WireGuard interface", "err", err)
		}
		os.Exit(agent.ExitWiped)
	}
	api.Netshares = func() any { return agent.Netshares(n, *useExit) }
	// Storage nodes may be hidden services ("http://<address>.onion").
	api.Advice = func(ctx context.Context) any { return energyAdvice(ctx, dir) }
	var cloudKeys *agent.CloudKeys
	var ownerKeys *agent.OwnerKeys
	idAPI := identityAPI{dir: dir, network: networkInfo(*server, *p2pConf), keys: &cloudKeys, owner: &ownerKeys}
	if rt != nil && rt.Gossip() != nil {
		idAPI.boot = rt.Gossip().OwnerAddrs
	}
	api.Identity = idAPI
	api.PlaySetup = playSetupAPI{s: &agent.PlaySetup{Dir: dir, Logger: logger}, user: *sbUser}
	found := func() []string { return agent.StorageNodes(n) }
	if *localRange == "" {
		// The first network's agent keeps the one private cloud, on storage
		// from the device's other networks too.
		others := agent.OtherNetworksNodes(filepath.Dir(controlSocket(dir, *ctlSocket)))
		found = func() []string { return append(agent.StorageNodes(n), others()...) }
	}
	zkAPI := agent.NewZKAPI(dir, *zkNodes, *zkK, *zkM, onionCtl.HTTPClient(60*time.Second), found)
	api.ZK = zkAPI
	go zkAPI.Keep(ctx, logger)
	resources = agent.NewResources(ctx, n, src, dir)
	api.Resources = resources
	if gw, ok := gateway.(*mesh.Gateway); ok {
		offers = agent.OpenOffers(n, dir)
		offers.Disk = func() (int64, int64, bool) { return agent.DiskSpace(filepath.Join(dir, "storage")) }
		offers.Totals = gw.Totals
		offers.DNS = &agent.JobDNS{Logger: logger}
		api.Offers = offers.API()
		go offers.Run(ctx)
		storage := &agent.StorageHost{Offers: offers, N: n, Dir: dir, Logger: logger}
		offers.StorageUsed, offers.StorageUsedBy = storage.Used, storage.UsedBy
		go storage.Run(ctx)
	}
	// Short codes (five words, three numbers) for adding devices: the
	// machine's first network answers for them nearby and on the public DHT.
	var shorts *p2p.ShortServer
	if *localRange == "" {
		shorts = &p2p.ShortServer{Logger: logger}
		go func() {
			if err := shorts.ServeLAN(ctx); err != nil && ctx.Err() == nil {
				logger.Warn("short codes nearby", "err", err)
			}
		}()
	}
	if hs, ok := src.(*coord.HTTPSource); ok && hs.DeviceCert() != nil {
		api.Pair = (&agent.Pairing{Src: hs, StateDir: dir, N: n, Short: shorts}).API()
		lc := &agent.LostControl{Src: hs, StateDir: dir}
		lostCtl = lc
		api.Lost = lc.API()
		api.Verify = (&agent.Verify{N: n, L: lc, StateDir: dir}).API()
		credits = &agent.Credits{N: n, Src: hs, Cal: &agent.Calendars{N: n, Src: hs}, Host: *energyCfg != "", Logger: logger}
		api.Credits = credits.API()
		if offers != nil {
			offers.NoCredit = credits.NoCredit
		}
		go credits.Run(ctx)
		onionCtl.N, onionCtl.Src, onionCtl.Offers = n, hs, offers
		api.Onion = onionCtl.View
		api.OnionConnect = func(spec string) error { return onionCtl.Connect(ctx, spec) }
		go onionCtl.RunRelay(ctx)
		go (&agent.Attester{N: n, Src: hs}).Run(ctx)
		for _, spec := range splitSemi(*onionServe) {
			if err := onionCtl.Serve(ctx, spec); err != nil {
				fatal(logger, fmt.Errorf("-onion-serve: %w", err))
			}
		}
		for _, spec := range splitSemi(*onionConnect) {
			if err := onionCtl.Connect(ctx, spec); err != nil {
				fatal(logger, fmt.Errorf("-onion-connect: %w", err))
			}
		}
		lostMode = &agent.LostMode{N: n, Src: hs, Dir: dir, Logger: logger, Teardown: func() { link.Delete() }}
		go lostMode.Watch(ctx)
		go lostMode.PublishOwnerCert(ctx)
		if *beaconSink != "" || *beaconDNS != "" {
			sink := &agent.BeaconSink{Src: hs, Logger: logger}
			if *beaconSink != "" {
				go func() {
					srv := &http.Server{Addr: *beaconSink, Handler: sink, ReadHeaderTimeout: 10 * time.Second}
					logger.Info("taking lost devices' reports", "listen", *beaconSink)
					if err := srv.ListenAndServe(); err != nil {
						logger.Error("beacon sink", "err", err)
					}
				}()
			}
			if *beaconDNS != "" {
				if *beaconDomain == "" {
					fatal(logger, fmt.Errorf("-beacon-dns needs -beacon-domain"))
				}
				go func() {
					logger.Info("taking lost devices' reports over DNS", "listen", *beaconDNS, "domain", *beaconDomain)
					if err := sink.ServeDNS(ctx, *beaconDNS, *beaconDomain); err != nil && ctx.Err() == nil {
						logger.Error("beacon DNS", "err", err)
					}
				}()
			}
		}
	}
	// Jobs and play: other devices' APIs, signed as this device (with a
	// coordinator or without).
	var peer coord.Peer
	if hs, ok := src.(*coord.HTTPSource); ok && hs.DeviceCert() != nil {
		peer = hs
	} else if rt != nil && rt.Peer != nil {
		peer = rt.Peer
	}
	// The owner's devices among themselves, and invites (answered by any
	// of them, with a coordinator or without).
	var ways *agent.Ways
	var coOwn *agent.CoOwn
	if peer != nil {
		anchors, err := cert.NewTrustAnchors([]string{peer.DeviceCert().Anchor()})
		if rt != nil {
			anchors, err = rt.Anchors, nil
		}
		if err == nil {
			sib := &agent.Siblings{N: n, Peer: peer, Anchors: anchors, Logger: logger}
			// The owner sets up this machine's offers from their other
			// devices too (not phones), and theirs from here.
			if rt != nil && !peer.DeviceCert().Mobile {
				// Co-ownership: before the API is served, so that nothing on a
				// co-owned machine runs without its guard.
				co := &agent.CoOwn{Dir: dir, N: n, Peer: peer, Signer: rt.Peer.Signer, Anchors: anchors, Siblings: sib, Logger: logger,
					Gossip: rt.Gossip(), Base: machine.Base, RunDir: filepath.Dir(controlSocket(dir, *ctlSocket))}
				if err := co.Load(); err != nil {
					fatal(logger, fmt.Errorf("co-ownership: %w", err))
				}
				api.CoOwn, api.Guard, coOwn = co, co.Guard, co
				if offers != nil {
					offers.CoOwners, offers.Suspended = co.Shares, co.CutOff
				}
				co.API, co.Exit = api.Handler(), machine.Exit
			}
			sib.Manage, api.Remote = api.Handler(), sib.ManageRemote
			sib.ShareRaw("/v1/sibling/agent", agent.ServeAgent)
			go seen.Sync(ctx, sib) // a new device learns of the ones that are off
			if peer.DeviceCert().Mobile {
				// A mobile device: its owner key (if it holds it) signs only
				// after its owner unlocked it.
				lock := &agent.KeyLock{}
				cert.SetOwnerKeyGate(lock.Gate)
				api.KeyLock = lock
			}
			if lostCtl != nil {
				lostCtl.Siblings = sib
				lostCtl.ServeReports() // opens reports for the owner's mobile devices
			}
			machine.Peer, machine.Siblings, machine.Anchors = peer, sib, anchors
			api.Machine = machine
			go sib.Serve(ctx)
			inv := &agent.Invites{N: n, Siblings: sib, StateDir: dir, Logger: logger}
			if hs, ok := src.(*coord.HTTPSource); ok {
				inv.Src = hs
			}
			if rt != nil {
				inv.P2P = &agent.InviteNet{Node: rt.Node, Gossip: rt.Gossip(), Config: rt.Config}
			}
			api.Invites = inv
			if api.Pair == nil && rt != nil {
				// Adding own devices without a coordinator: over libp2p.
				pr := &agent.Pairing{StateDir: dir, Invites: inv, N: n, Elsewhere: *localRange != "" && rt.Config.Private != "", Short: shorts}
				pr.Wire()
				api.Pair = pr.API()
				// Machines nearby that want to be added (the first network only).
				if *localRange == "" && !peer.DeviceCert().Mobile {
					nb := &agent.Nearby{Pairing: pr, Name: peer.DeviceCert().Name, Logger: logger}
					go func() {
						if err := nb.Serve(ctx); err != nil && ctx.Err() == nil {
							logger.Warn("machines nearby", "err", err)
						}
					}()
					api.Nearby = nb.API()
				}
			}
			inv.Start(ctx)
			// The owner's ways out, for all their devices and containers.
			settings := &agent.Settings{Dir: dir, Siblings: sib}
			go settings.Run(ctx)
			api.Settings = settings
			if rt != nil {
				go settings.KeepQuiet(ctx, rt.Gossip(), peer.DeviceCert().Name, rt.Config.Roles, rt.Config.IsMeetingPoint())
			}
			(&agent.ExitService{Offers: offers, Siblings: sib}).Start()
			// A new cloud key when one of the owner's devices is gone.
			zkapi, _ := api.ZK.(*agent.ZKAPI)
			cloudKeys = &agent.CloudKeys{Dir: dir, Siblings: sib, ZK: zkapi, Logger: logger}
			cloudKeys.Start(ctx)
			// A new owner key too: the old one, and what only it signed,
			// stops counting.
			ownerKeys = &agent.OwnerKeys{Dir: dir, N: n, Siblings: sib, Peer: peer, Invites: inv, Anchors: anchors, Logger: logger}
			if hs, ok := src.(*coord.HTTPSource); ok {
				ownerKeys.Src = hs
			}
			if rt != nil {
				ownerKeys.Gossip = rt.Gossip()
			}
			if *localRange == "" {
				ownerKeys.OtherNetworks = agent.TellOtherNetworks(filepath.Dir(controlSocket(dir, *ctlSocket)), logger)
			}
			ownerKeys.Start(ctx)
			if *localRange == "" && rt != nil {
				// The owner's private network, kept on this machine next to
				// its first one.
				pn := &agent.PrivateNet{Base: dir, RunDir: filepath.Dir(controlSocket(dir, *ctlSocket)), Owner: *ctlOwner,
					N: n, Siblings: sib, Policy: defaultPolicy(), Logger: logger}
				if agent.CanAddNetworks() {
					pn.UseSystemd(*name)
				}
				pn.Start(ctx)
			}
			if rt != nil {
				api.NetOffer = func() (any, error) { return agent.Offer(dir, rt, n) }
			}
			me := peer.DeviceCert().Owner
			api.DeviceGone = func(device, owner string) {
				if owner != "" && owner == me {
					if err := ownerKeys.Succeed(context.Background(), device); err != nil {
						logger.Warn("new owner key", "err", err)
					}
					if err := cloudKeys.Rotate(context.Background()); err != nil {
						logger.Warn("new cloud key", "err", err)
					} else {
						logger.Info("your private cloud has a new key", "because", device)
					}
				}
			}
			if coOwn != nil {
				coOwn.Invites, coOwn.Gone = inv, api.DeviceGone
				coOwn.Start(ctx)
			}
			ways = &agent.Ways{N: n, Settings: settings, Offers: offers, Peer: peer, Logger: logger}
			api.ExitCandidates = ways.Candidates
		}
	}
	// Bookings and credit: with a coordinator there, without one on each
	// machine that shares itself.
	cal := &agent.Calendars{N: n, Peer: peer}
	if hs, ok := src.(*coord.HTTPSource); ok && hs.DeviceCert() != nil {
		cal.Src = hs
	}
	resources.Cal = cal
	if rt != nil && peer != nil {
		credits = &agent.Credits{N: n, Cal: cal, Logger: logger}
		api.Credits = credits.API()
		go credits.Run(ctx)
		if offers != nil {
			bh := &agent.BookHost{N: n, Offers: offers, Resources: resources, Dir: dir, Anchors: rt.Anchors, Logger: logger}
			offers.Holds = bh.Holds
			go bh.Run(ctx)
		}
	}
	if peer != nil {
		jc := &agent.JobClient{N: n, Src: peer, Offers: offers, Ways: ways}
		api.Jobs = jc.API()
		api.Containers = jc.ContainersAPI()
		go jc.Sweep(ctx)
		if *sbUser != "" {
			if offers == nil {
				fatal(logger, fmt.Errorf("-sandbox-user needs this device to forward (not -share=false)"))
			}
			anchors, err := cert.NewTrustAnchors([]string{peer.DeviceCert().Anchor()})
			if rt != nil {
				anchors, err = rt.Anchors, nil
			}
			if err != nil {
				fatal(logger, err)
			}
			offers.CanPlay = true
			jh := &agent.JobHost{N: n, Offers: offers, Runner: sandbox.Runner{User: *sbUser, Podman: *sbPodman}, Anchors: anchors, Logger: logger, StateDir: dir,
				Spaces: &agent.PlaySpaces{StateDir: dir}}
			go jh.Serve(ctx)
			logger.Info("taking granted jobs", "sandbox_user", *sbUser, "port", agent.JobPort)
		}
	}
	if *energyCfg != "" {
		up, err := agent.NewUpkeep(*energyCfg, dir, n, logger)
		if err != nil {
			fatal(logger, err)
		}
		if gw, ok := gateway.(*mesh.Gateway); ok {
			up.Usage = gw.Usage
		}
		upkeep = up
		if coOwn != nil {
			up.CoOwners = coOwn.Shares
			coOwn.MeasuresUpkeep(func() *energy.Statement { st := up.Statement(); return &st })
		}
		api.Upkeep = func() any { return up.View() }
		go up.Run(ctx)
		logger.Info("measuring upkeep", "config", *energyCfg)
	}
	if *aiCfg != "" {
		cfg, err := aiproxy.LoadConfig(*aiCfg)
		if err != nil {
			fatal(logger, err)
		}
		px, err := aiproxy.New(cfg)
		if err != nil {
			fatal(logger, err)
		}
		api.AI = func() any { return px.Stats() }
		go func() {
			if err := px.Run(ctx); err != nil {
				logger.Error("AI endpoint proxy stopped", "err", err)
			}
		}()
		logger.Info("sharing the AI endpoint", "listen", cfg.Listen, "upstream", cfg.Upstream, "concurrent", cfg.Concurrent)
	}
	guard := agent.NewGuard(n, api, agent.LinuxTriggers, logger)
	guard.SSID = currentSSID
	guard.Router, guard.Home = agent.RouterMAC, agent.NewHomeBook(dir)
	guard.Dir, machine.Guard = dir, guard
	if rt != nil {
		guard.Contact = rt.Gossip().LastHeard
	}
	guard.Wipe = func() {
		if lostMode != nil {
			lostMode.Enter(ctx, "autopanic") // wipes, then only reports where it is
		}
		logger.Warn("AUTOPANIC: wiping keys and shutting down")
		agent.Wipe(dir, logger)
		agent.MarkWiped(dir, "autopanic")
		if err := link.Delete(); err != nil {
			logger.Warn("could not remove the WireGuard interface", "err", err)
		}
		os.Exit(agent.ExitWiped)
	}
	go guard.Run(ctx)

	if err := agentapi.Serve(ctx, api.Handler(), controlSocket(dir, *ctlSocket), *ctlOwner); err != nil {
		logger.Warn("control API unavailable", "err", err)
	} else {
		logger.Info("control API", "socket", controlSocket(dir, *ctlSocket), "mode", api.Mode)
	}

	logger.Info("starting", "device", *name, "pubkey", id.PublicKey.String(), "iface", *iface)

	// A sync loop that stops coming round: start afresh.
	go agent.ProveUpdate(ctx, dir, n.Alive, logger)
	go agent.WatchStall(ctx, n.Alive, 5*time.Minute, logger, func() { os.Exit(1) })
	if err := n.Run(ctx); err != nil && ctx.Err() == nil {
		fatal(logger, err)
	}
	logger.Info("shutting down")
	if coOwn != nil {
		coOwn.Stopped()
	}
}

// resolveStateDir returns the identity directory, creating it if needed.
// startStorageNode serves this device's cloud chunk store. The token is
// shared with ratlines-cloud (RATLINES_STORAGE_TOKEN), never a flag, so
// it doesn't show up in the process list.
func startStorageNode(ctx context.Context, dir, addr string, logger *slog.Logger) error {
	token := os.Getenv("RATLINES_STORAGE_TOKEN")
	if token == "" || addr == "" {
		return fmt.Errorf("-storage-dir needs -storage-listen and RATLINES_STORAGE_TOKEN")
	}
	st, err := blobstore.New(dir, token)
	if err != nil {
		return err
	}
	srv := &http.Server{Addr: addr, Handler: st.Handler(), ReadHeaderTimeout: 15 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	// The mesh IP only exists once the WireGuard interface is up, so
	// keep trying to bind until it does.
	go func() {
		warned := false
		for ctx.Err() == nil {
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				if !warned {
					logger.Info("storage node waiting for its address", "listen", addr, "err", err)
					warned = true
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				continue
			}
			logger.Info("cloud storage node serving", "dir", dir, "listen", addr)
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				logger.Error("storage node stopped", "err", err)
			}
			return
		}
	}()
	return nil
}

// controlSocket is where the agent API lives.
func controlSocket(stateDir, flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return filepath.Join(stateDir, "agent.sock")
}

// clientSocket is the running agent's control socket for a command that
// talks to it: the state dir's, or, when no agent runs there, the system
// agent's (the service's, which the user it was set up for may use
// without sudo).
func clientSocket(stateDir, flagValue string) string {
	sock := controlSocket(stateDir, flagValue)
	if flagValue != "" {
		return sock
	}
	if _, err := os.Stat(sock); err != nil {
		if _, err := os.Stat(systemSocket); err == nil {
			return systemSocket
		}
	}
	return sock
}

const systemSocket = "/run/ratlines/agent.sock"

func resolveStateDir(override string) (string, error) {
	dir := override
	if dir == "" {
		base, err := os.UserConfigDir()
		if err != nil {
			return "", fmt.Errorf("resolve user config dir: %w", err)
		}
		dir = filepath.Join(base, "ratlines")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create state dir: %w", err)
	}
	return dir, nil
}

// runSignCert signs a certificate for another device. The caller must
// be an owner with their signing key in the state dir.
func runSignCert(logger *slog.Logger, stateDir, name, wgKey, signingKey, rolesCSV string, expiry time.Duration, owner cert.Owner) {
	if name == "" || wgKey == "" || signingKey == "" || rolesCSV == "" {
		fatal(logger, fmt.Errorf("-sign-cert requires -for-name, -for-key, -for-signing-key, and -for-roles"))
	}

	issuer, err := cert.LoadSigningIdentity(stateDir)
	if err != nil {
		fatal(logger, fmt.Errorf("load signing key (run -gen-signing-key first): %w", err))
	}

	var roles []string
	for _, r := range strings.Split(rolesCSV, ",") {
		r = strings.TrimSpace(r)
		if r != "" {
			roles = append(roles, r)
		}
	}

	var expiresAt time.Time
	if expiry > 0 {
		expiresAt = time.Now().Add(expiry)
	}

	c, err := cert.SignOwnedCertificate(name, wgKey, signingKey, roles, expiresAt, owner, issuer)
	if err != nil {
		fatal(logger, err)
	}

	out, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		fatal(logger, err)
	}
	fmt.Println(string(out))
}

// runRenewCert re-signs an existing certificate with a new expiry.
func runRenewCert(logger *slog.Logger, stateDir, certPath string, expiry time.Duration) {
	issuer, err := cert.LoadSigningIdentity(stateDir)
	if err != nil {
		fatal(logger, fmt.Errorf("load signing key: %w", err))
	}

	raw, err := os.ReadFile(certPath)
	if err != nil {
		fatal(logger, fmt.Errorf("read certificate: %w", err))
	}
	var old cert.Certificate
	if err := json.Unmarshal(raw, &old); err != nil {
		fatal(logger, fmt.Errorf("parse certificate: %w", err))
	}

	var expiresAt time.Time
	if expiry > 0 {
		expiresAt = time.Now().Add(expiry)
	}

	renewed, err := cert.RenewCertificate(old, expiresAt, issuer)
	if err != nil {
		fatal(logger, err)
	}

	out, err := json.MarshalIndent(renewed, "", "  ")
	if err != nil {
		fatal(logger, err)
	}
	fmt.Println(string(out))
}

func fatal(logger *slog.Logger, err error) {
	logger.Error("fatal", "err", err)
	os.Exit(1)
}

// setupTPM seals this device's key files under a key the TPM holds
// (pkg/tpmkey): copied elsewhere, they don't open.
func setupTPM(mode, dir string, logger *slog.Logger) error {
	if mode == "off" {
		return nil
	}
	path := filepath.Join(dir, "tpm.key")
	if !tpmkey.Available() {
		if mode == "on" {
			return fmt.Errorf("-tpm on, but %s isn't usable (run as root, on a machine with a TPM 2.0)", tpmkey.Device)
		}
		if _, err := os.Stat(path); err == nil {
			logger.Debug("key files are sealed by the TPM, which this process can't reach")
		}
		return nil
	}
	k, err := tpmkey.DataKey(path)
	if err != nil {
		return err
	}
	return secretfile.SetKey(k)
}

func splitList(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func splitSemi(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ";") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
