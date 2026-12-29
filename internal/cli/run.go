package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/XGFan/joy-api/apikit"
	"github.com/guofan/pio/internal/api"
	"github.com/guofan/pio/internal/auth"
	"github.com/guofan/pio/internal/latency"
	"github.com/guofan/pio/internal/listener"
	"github.com/guofan/pio/internal/programapi"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	syncpkg "github.com/guofan/pio/internal/sync"
	"github.com/guofan/pio/internal/tunnel"
	"github.com/guofan/pio/internal/web"
	"github.com/guofan/pio/internal/webshare"
	"github.com/guofan/pio/internal/ws"
)

// runDaemon is the long-running 'run' subcommand: opens DB, builds routing,
// starts HTTP+SOCKS5 listeners + sync loop + REST/WS API, blocks on ctx.
func runDaemon(ctx context.Context, deps Deps, args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(deps.Stderr)
	dataDir := fs.String("data-dir", "", "override the default data directory")
	webBind := fs.String("web-bind", "", "if non-empty, also serve the web admin panel on this addr (e.g. 0.0.0.0:9090)")
	webPassword := fs.String("web-password", "", "password for the web admin panel; alternatively set $PIO_WEB_PASSWORD")
	webAuthMode := fs.String("web-auth-mode", "", `web panel auth mode: "password" (default) or "forward-auth" (trust an upstream proxy identity header); alternatively set $PIO_WEB_AUTH_MODE`)
	webAuthHeader := fs.String("web-auth-header", "", "in forward-auth mode, the request header carrying the authenticated identity (default Remote-Email); alternatively set $PIO_WEB_AUTH_HEADER")
	trustedProxiesFlag := fs.String("trusted-proxies", "", "comma-separated IP addresses or CIDR ranges of trusted reverse proxies for /subscription rate limiting; alternatively set $PIO_TRUSTED_PROXIES")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if v := os.Getenv("PIO_TRUSTED_PROXIES"); v != "" {
		*trustedProxiesFlag = v
	}
	trustedProxies, err := parseTrustedProxies(*trustedProxiesFlag)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "PIO_TRUSTED_PROXIES: %v\n", err)
		return 2
	}
	if *webBind != "" {
		// Env overrides flags (consistent with the other declarative-deploy knobs).
		if v := os.Getenv("PIO_WEB_AUTH_MODE"); v != "" {
			*webAuthMode = v
		}
		if v := os.Getenv("PIO_WEB_AUTH_HEADER"); v != "" {
			*webAuthHeader = v
		}
		if *webAuthMode == "" {
			*webAuthMode = web.AuthModePassword
		}
		switch *webAuthMode {
		case web.AuthModeForwardAuth:
			// Password is not used; identity comes from the trusted header.
		case web.AuthModePassword:
			if envPwd := os.Getenv("PIO_WEB_PASSWORD"); envPwd != "" {
				*webPassword = envPwd
			}
			if *webPassword == "" {
				fmt.Fprintln(deps.Stderr, "run: --web-bind requires --web-password (or $PIO_WEB_PASSWORD)")
				return 2
			}
		default:
			fmt.Fprintf(deps.Stderr, "run: invalid --web-auth-mode %q (want %q or %q)\n", *webAuthMode, web.AuthModePassword, web.AuthModeForwardAuth)
			return 2
		}
	}
	dir, err := resolveDataDir(*dataDir)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "data dir: %v\n", err)
		return 1
	}
	db, masterKey, err := openDB(ctx, dir)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "open: %v\n", err)
		return 1
	}
	defer db.Close()

	settings, err := repo.LoadSettings(ctx, db)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "settings: %v\n", err)
		return 1
	}
	// Env-var overrides for declarative deployments (K8s, systemd). When
	// set, they win over the persisted values and are written back to the
	// DB so the web UI reflects the actual listener state.
	if v := os.Getenv("PIO_PROXY_BIND"); v != "" {
		settings.ProxyBind = v
	}
	if v := os.Getenv("PIO_PROXY_AUTOSTART"); v == "true" || v == "1" {
		settings.ProxyEnabled = true
	}
	if err := repo.UpdateSettings(ctx, db, settings); err != nil {
		fmt.Fprintf(deps.Stderr, "settings persist: %v\n", err)
		return 1
	}
	// SOCKS5 UDP ASSOCIATE relay sockets: env-only, like the other
	// declarative-deploy knobs, since they only matter where ports are mapped.
	udpCfg := listener.UDPConfig{AdvertiseHost: os.Getenv("PIO_UDP_ADVERTISE_HOST")}
	udpCfg.PortMin, udpCfg.PortMax, err = listener.ParseUDPPortRange(os.Getenv("PIO_UDP_PORT_RANGE"))
	if err != nil {
		fmt.Fprintf(deps.Stderr, "PIO_UDP_PORT_RANGE: %v\n", err)
		return 2
	}
	if err := listener.ValidateAdvertiseHost(udpCfg.AdvertiseHost); err != nil {
		fmt.Fprintf(deps.Stderr, "PIO_UDP_ADVERTISE_HOST: %v\n", err)
		return 2
	}
	bound, err := parseBoundListeners(os.Getenv("PIO_BOUND_LISTENERS"))
	if err != nil {
		fmt.Fprintf(deps.Stderr, "PIO_BOUND_LISTENERS: %v\n", err)
		return 2
	}
	clientKeys, err := apikit.ParseClientKeys(os.Getenv("CLIENT_API_KEYS"))
	if err != nil {
		fmt.Fprintf(deps.Stderr, "CLIENT_API_KEYS: %v\n", err)
		return 2
	}
	apiPort, err := parseAPIPort(os.Getenv("API_PORT"))
	if err != nil {
		fmt.Fprintf(deps.Stderr, "API_PORT: %v\n", err)
		return 2
	}
	progAddr, err := programAPIAddr(os.Getenv("API_BIND"), apiPort)
	if err != nil {
		fmt.Fprintf(deps.Stderr, "API_BIND: %v\n", err)
		return 2
	}
	publicURL := strings.TrimRight(strings.TrimSpace(os.Getenv("PUBLIC_URL")), "/")
	if publicURL == "" {
		publicURL = fmt.Sprintf("http://127.0.0.1:%d", apiPort)
	}
	// Seed the built-in "default" upstream before hydration so it is always
	// routable and is a valid FK target for local_users.upstream_proxy_id.
	if err := repo.EnsureDefaultUpstream(ctx, db); err != nil {
		fmt.Fprintf(deps.Stderr, "ensure default upstream: %v\n", err)
		return 1
	}
	core := routing.NewCore(db, masterKey)
	if err := core.Hydrate(ctx); err != nil {
		fmt.Fprintf(deps.Stderr, "hydrate: %v\n", err)
		return 1
	}
	mgr := tunnel.New(core)
	reg := registry.New()
	hub := ws.NewHub(slog.Default())
	defer hub.Close()
	denyList := auth.New(nil)

	// LAN bind warning (US-019 spec). One stderr line when the unified proxy
	// port is bound to a non-loopback address.
	if !isLoopback(settings.ProxyBind) {
		fmt.Fprintf(deps.Stderr,
			"WARNING: proxy listener bound to %s:%d is reachable from LAN; clients on the LAN can use this HTTP/SOCKS5 proxy if they have valid credentials.\n",
			settings.ProxyBind, settings.ProxyPort)
	}

	// Listener set: state machine for the HTTP+SOCKS5 listeners. Settings
	// (bind/port) are editable only while stopped and take effect on the next
	// Start; explicit Start/Stop endpoints flip running state. Daemon doesn't
	// bind here — startBound below uses runCtx so the Serve goroutines can be
	// cancelled by daemon shutdown.
	lset := &listenerSet{mgr: mgr, reg: reg, denyList: denyList, udp: udpCfg, bound: bound}

	syncSvc := syncpkg.NewService(db, masterKey, syncpkg.DefaultFetcherFactory)

	// Background sync loop: one goroutine per ApiKey row, ticking at
	// settings.SyncIntervalMinutes (min 5 minutes guard).
	interval := time.Duration(settings.SyncIntervalMinutes) * time.Minute
	if interval < 5*time.Minute {
		interval = 60 * time.Minute
	}

	apiSrv := api.New(api.Deps{
		DB: db, MasterKey: masterKey, Core: core, Registry: reg, Hub: hub,
		DenyList: denyList, TrustedProxies: trustedProxies, DataDir: dir,
		SyncKey: func(ctx context.Context, keyID int64) error {
			err := syncSvc.SyncKey(ctx, keyID)
			if err == nil {
				_ = core.RebuildAfterSync(ctx, func(u, oldUp string) {
					reg.CloseByUserUpstream(u, oldUp)
					hub.Broadcast("mapping_broken", map[string]any{"username": u, "old_upstream_id": oldUp})
				})
			}
			return err
		},
		StartProxy:           nil, // wired below
		StopProxy:            nil, // wired below
		ProxyStatus:          nil, // wired below
		ShutdownFn:           nil, // wired below once shutdownCh is in scope
	})

	port, err := apiSrv.Bind("127.0.0.1:0")
	if err != nil {
		fmt.Fprintf(deps.Stderr, "api bind: %v\n", err)
		return 1
	}
	if err := apiSrv.WriteAPIPortFile(); err != nil {
		fmt.Fprintf(deps.Stderr, "write api.port: %v\n", err)
		return 1
	}
	_ = repo.SaveAPIPort(ctx, db, port)

	// Single ctx for all subsystems. SIGTERM, SIGINT, or POST /shutdown cancels.
	runCtx, cancelAll := context.WithCancel(ctx)
	defer cancelAll()

	// Honor persisted proxy_enabled on boot. A bind failure here is logged
	// but NOT fatal — the daemon keeps the REST surface up so the UI can
	// show the error and let the user pick a different port.
	if settings.ProxyEnabled {
		if err := lset.Start(runCtx, settings.ProxyBind, settings.ProxyPort); err != nil {
			fmt.Fprintf(deps.Stderr, "startup proxy bind failed (proxy stays stopped): %v\n", err)
		}
	}

	running, proxyAddr := lset.Status()
	fmt.Fprintf(deps.Stdout, "piod run: api=127.0.0.1:%d  proxy_running=%v  proxy=%s\n",
		port, running, proxyAddr)

	apiSrv.Deps().ShutdownFn = cancelAll
	apiSrv.Deps().StartProxy = func() error {
		latest, err := repo.LoadSettings(context.Background(), db)
		if err != nil {
			return err
		}
		if err := lset.Start(runCtx, latest.ProxyBind, latest.ProxyPort); err != nil {
			return err
		}
		return repo.SetProxyEnabled(context.Background(), db, true)
	}
	apiSrv.Deps().StopProxy = func() error {
		lset.Stop()
		return repo.SetProxyEnabled(context.Background(), db, false)
	}
	apiSrv.Deps().ProxyStatus = func() (bool, string) {
		return lset.Status()
	}
	apiSrv.Deps().ReplaceUpstream = func(ctx context.Context, upstreamID string, in api.ReplaceUpstreamInput) (*api.ReplaceUpstreamResult, error) {
		up, err := repo.GetUpstream(ctx, db, upstreamID)
		if err != nil {
			return nil, err // repo.ErrNotFound → 404 in the handler
		}
		if up.Source != repo.SourceWebshare || up.SourceApiKeyID == nil {
			return nil, api.ErrNotWebshareUpstream
		}
		rw := webshare.ReplaceWith{Type: in.ReplaceWith}
		switch in.ReplaceWith {
		case "country":
			rw.CountryCode = in.CountryCode
		case "asn":
			rw.ASNNumbers = in.ASNNumbers
		}
		res, err := syncSvc.ReplaceByIP(ctx, *up.SourceApiKeyID, up.Host, rw, in.DryRun)
		if err != nil {
			return nil, err
		}
		// A real replacement changed the account's proxy list. Webshare
		// processes it asynchronously (the response is "pending"), so re-sync
		// in a bounded loop until the replaced proxy disappears from the
		// account — then the local DB reliably reflects the new proxy. Rebuild
		// routing afterwards (prunes the now-deleted old upstream + tears down
		// its connections).
		if !in.DryRun {
			var lastSyncErr error
			for attempt := 0; attempt < 6; attempt++ {
				if attempt > 0 {
					time.Sleep(time.Second)
				}
				if lastSyncErr = syncSvc.SyncKey(ctx, *up.SourceApiKeyID); lastSyncErr != nil {
					continue
				}
				if _, gerr := repo.GetUpstream(ctx, db, upstreamID); errors.Is(gerr, repo.ErrNotFound) {
					break // old proxy gone → the replacement is reflected locally
				}
			}
			if lastSyncErr != nil {
				fmt.Fprintf(deps.Stderr, "replace: re-sync after replace failed: %v\n", lastSyncErr)
			}
			_ = core.RebuildAfterSync(ctx, func(u, oldUp string) {
				reg.CloseByUserUpstream(u, oldUp)
				hub.Broadcast("mapping_broken", map[string]any{"username": u, "old_upstream_id": oldUp})
			})
			_ = repo.AuditLog(ctx, db, "ui", "proxy_replace",
				fmt.Sprintf(`{"upstream_id":%q,"replace_with":%q}`, upstreamID, in.ReplaceWith))
			hub.Broadcast("proxy_replaced", map[string]any{"upstream_id": upstreamID})
		}
		return &api.ReplaceUpstreamResult{
			DryRun:         res.DryRun,
			State:          res.State,
			ProxiesRemoved: res.ProxiesRemoved,
			ProxiesAdded:   res.ProxiesAdded,
		}, nil
	}
	apiSrv.Deps().TestAllLatency = func(ctx context.Context) ([]api.LatencyResult, error) {
		ups, err := repo.ListAllResolvedUpstreams(ctx, db, masterKey)
		if err != nil {
			return nil, err
		}
		list := make([]repo.ResolvedUpstream, 0, len(ups))
		for _, u := range ups {
			list = append(list, *u)
		}
		return persistLatency(ctx, db, latency.RunBatch(ctx, mgr, list, 10))
	}
	// Single-upstream probe: same persistence contract as the batch above
	// (-1 records a failed probe), just scoped to one id so the UI can test a
	// freshly added manual proxy without probing every synced upstream.
	apiSrv.Deps().TestUpstreamLatency = func(ctx context.Context, upstreamID string) (*api.LatencyResult, error) {
		ups, err := repo.ListAllResolvedUpstreams(ctx, db, masterKey)
		if err != nil {
			return nil, err
		}
		up, ok := ups[upstreamID]
		if !ok {
			return nil, repo.ErrNotFound
		}
		out, err := persistLatency(ctx, db, latency.RunBatch(ctx, mgr, []repo.ResolvedUpstream{*up}, 1))
		if err != nil {
			return nil, err
		}
		return &out[0], nil
	}
	apiSrv.Deps().WebshareReplaceOptions = func(ctx context.Context, keyID int64) (*api.ReplaceOptions, error) {
		cfg, err := syncSvc.WebshareConfig(ctx, keyID)
		if err != nil {
			return nil, err
		}
		out := &api.ReplaceOptions{}
		for cc, n := range cfg.AvailableCountries {
			out.Countries = append(out.Countries, api.ReplaceOptionCountry{Code: cc, Available: n})
		}
		sort.Slice(out.Countries, func(i, j int) bool { return out.Countries[i].Code < out.Countries[j].Code })
		for _, a := range cfg.AvailableASNs {
			out.ASNs = append(out.ASNs, api.ReplaceOptionASN{Number: a.Number, Name: a.Name, Available: a.Available})
		}
		return out, nil
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-signals
		cancelAll()
	}()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _ = apiSrv.Serve(runCtx) }()

	// Optional LAN web admin panel. Lives on its own listener with cookie
	// auth in front of the same /api/v1/* handler set the Mac app uses on
	// loopback. Bind failure here is fatal — the operator asked for the
	// listener and a partial bring-up would be confusing.
	if *webBind != "" {
		webSrv, err := web.New(web.Options{
			Bind:                *webBind,
			AuthMode:            *webAuthMode,
			Password:            *webPassword,
			TrustedHeader:       *webAuthHeader,
			// Forward-auth trust only for the proxy-served hostname(s), so a
			// DNS-rebound page reaching 9090 through a proxy can't forge it.
			TrustedHosts: splitList(os.Getenv("PIO_WEB_TRUSTED_HOSTS")),
			APIHandler:          apiSrv.Handler(),
			SubscriptionHandler: apiSrv.SubscriptionHandler(),
		})
		if err != nil {
			fmt.Fprintf(deps.Stderr, "web: %v\n", err)
			cancelAll()
			return 1
		}
		webPort, err := webSrv.Bind()
		if err != nil {
			fmt.Fprintf(deps.Stderr, "web bind %s: %v\n", *webBind, err)
			cancelAll()
			return 1
		}
		if !web.IsLoopbackBind(*webBind) {
			if *webAuthMode == web.AuthModeForwardAuth {
				hdr := *webAuthHeader
				if hdr == "" {
					hdr = web.DefaultTrustedHeader
				}
				fmt.Fprintf(deps.Stderr,
					"WARNING: web admin panel bound to %s in forward-auth mode trusts the %q header; it MUST sit behind a proxy that authenticates requests and strips client-supplied copies of that header, or auth is bypassable.\n",
					*webBind, hdr)
			} else {
				fmt.Fprintf(deps.Stderr,
					"WARNING: web admin panel bound to %s is reachable from LAN; anyone on the LAN can attempt the password challenge.\n",
					*webBind)
			}
		}
		fmt.Fprintf(deps.Stdout, "piod web: http://%s (port=%d)\n", *webBind, webPort)
		wg.Add(1)
		go func() { defer wg.Done(); _ = webSrv.Serve(runCtx) }()
	}

	// Program API surface (/v1/* and /openapi.json) on its own listener.
	progSrv := programapi.New(programapi.Deps{
		DB:                  db,
		Core:                core,
		Registry:            reg,
		Hub:                 hub,
		ProxyStatus:         apiSrv.Deps().ProxyStatus,
		TestAllLatency:      apiSrv.Deps().TestAllLatency,
		TestUpstreamLatency: apiSrv.Deps().TestUpstreamLatency,
		Keys:                clientKeys,
		PublicURL:           publicURL,
		Logger:              slog.Default(),
	})
	if _, err := progSrv.Bind(progAddr); err != nil {
		fmt.Fprintf(deps.Stderr, "program api bind %s: %v\n", progAddr, err)
		cancelAll()
		wg.Wait()
		lset.Stop()
		return 1
	}
	fmt.Fprintf(deps.Stdout, "piod program api: http://%s\n", progAddr)
	wg.Add(1)
	go func() { defer wg.Done(); _ = progSrv.Serve(runCtx) }()

	// Periodic sync goroutine: scans api_keys, kicks syncSvc on each
	// active key at the configured cadence.
	syncTickerDone := make(chan struct{})
	go func() {
		defer close(syncTickerDone)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
				keys, err := repo.ListApiKeys(runCtx, db)
				if err != nil {
					continue
				}
				for _, k := range keys {
					if !k.Active {
						continue
					}
					_ = syncSvc.SyncKey(runCtx, k.ID)
				}
				_ = core.RebuildAfterSync(runCtx, func(u, oldUp string) {
					reg.CloseByUserUpstream(u, oldUp)
					hub.Broadcast("mapping_broken", map[string]any{"username": u, "old_upstream_id": oldUp})
				})
			}
		}
	}()

	<-runCtx.Done()
	hub.Broadcast("shutting_down", nil)
	// Listener accept loops exit when runCtx is done (Serve's inner watcher
	// closes their sockets). 5s grace, then force-close remaining conns.
	graceTimer := time.NewTimer(5 * time.Second)
	defer graceTimer.Stop()
	select {
	case <-allClosed(reg):
	case <-graceTimer.C:
	}
	// Final hammer: force-close every conn by upstream. CloseByUpstream
	// scans every connection; the (user, upstream) index would miss
	// rule-routed ones, which hang off no CancelGroup.
	for _, c := range reg.SnapshotAll() {
		_ = reg.CloseByUpstream(c.UpstreamID)
	}

	wg.Wait()
	lset.Stop() // release listener sockets cleanly on shutdown
	<-syncTickerDone
	return 0
}

// isLoopback returns true for 127.0.0.1, ::1, or "localhost".
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// allClosed returns a channel that closes once the registry's connection
// count reaches zero. Polled every 100ms.
func allClosed(r *registry.ConnectionRegistry) <-chan struct{} {
	out := make(chan struct{})
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			if r.Len() == 0 {
				close(out)
				return
			}
		}
	}()
	return out
}

// splitList splits a comma-separated env value, dropping blanks.
func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// persistLatency records probe results (-1 marks a failed probe) and returns
// them in API form. RunBatch reports probes cut short by ctx as plain failures,
// so a done ctx returns its error and writes nothing.
func persistLatency(ctx context.Context, db repo.ExecCtx, results []latency.Result) ([]api.LatencyResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	out := make([]api.LatencyResult, 0, len(results))
	for _, r := range results {
		ms := -1
		if r.OK {
			ms = r.LatencyMS
		}
		if err := repo.UpdateUpstreamLatency(ctx, db, r.UpstreamID, ms, now); err != nil {
			return nil, fmt.Errorf("save latency of %s: %w", r.UpstreamID, err)
		}
		out = append(out, api.LatencyResult{UpstreamID: r.UpstreamID, OK: r.OK, LatencyMS: r.LatencyMS})
	}
	return out, nil
}

// programAPIAddr joins API_BIND (a host, default 127.0.0.1) with API_PORT.
// Loopback by default so a bare `piod run` (the Mac app) keeps the program
// API off the LAN; the Docker image sets API_BIND=0.0.0.0.
func programAPIAddr(rawBind string, port int) (string, error) {
	host := strings.TrimSpace(rawBind)
	if host == "" {
		host = "127.0.0.1"
	}
	if strings.Contains(host, ":") && net.ParseIP(host) == nil {
		return "", fmt.Errorf("invalid host %q (want a host or IP, without port)", rawBind)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}

// parseTrustedProxies parses a comma-separated list of IP addresses or CIDR
// ranges (IPv4 or IPv6) into normalized netip.Prefix entries. An empty or
// whitespace-only input returns nil, nil so non-proxied deployments ignore
// forwarded headers by default.
func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		tok := strings.TrimSpace(p)
		if tok == "" {
			return nil, fmt.Errorf("empty entry in %q", raw)
		}
		if strings.Contains(tok, "/") {
			pref, err := netip.ParsePrefix(tok)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", tok, err)
			}
			addr := pref.Addr().Unmap()
			if pref.Addr().Is4In6() {
				bits := pref.Bits() - 96
				if bits < 0 {
					bits = 0
				}
				pref = netip.PrefixFrom(addr, bits)
			}
			out = append(out, pref.Masked())
		} else {
			addr, err := netip.ParseAddr(tok)
			if err != nil {
				return nil, fmt.Errorf("invalid IP %q: %w", tok, err)
			}
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out, nil
}

// parseAPIPort parses API_PORT, defaulting to programapi.DefaultPort (9091).
func parseAPIPort(raw string) (int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return programapi.DefaultPort, nil
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid port %q (want 1-65535)", raw)
	}
	return port, nil
}
