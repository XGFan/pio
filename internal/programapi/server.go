// Package programapi exposes PIO's joy-v1 program surface (/v1/* and
// /openapi.json) on its own HTTP listener, backed by Huma v2 and joy-api/apikit.
package programapi

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/XGFan/joy-api/apikit"
	"github.com/danielgtaylor/huma/v2"
	"github.com/guofan/pio/internal/api"
	"github.com/guofan/pio/internal/model"
	"github.com/guofan/pio/internal/registry"
	"github.com/guofan/pio/internal/repo"
	"github.com/guofan/pio/internal/routing"
	"github.com/guofan/pio/internal/ws"
)

const (
	// DefaultPort is the default TCP port for the program API listener
	// (8080/8081 are used by proxy listeners; 9090 is the web admin panel).
	DefaultPort = 9091

	serviceTitle       = "pio"
	serviceSummary     = "Forward proxy manager for inspecting proxy status, upstreams, active connections, latency tests, and per-user domain routing rules."
	serviceDescription = "PIO pools upstream HTTP, HTTPS, and SOCKS5 proxies and exposes them through a unified local proxy port with per-user domain routing rules. Ask the owner for a client key and send it in the Authorization: Bearer <key> header. Typical workflow: check listener state with getProxyStatus, list available upstream proxies with listUpstreams to discover upstream IDs, inspect active traffic with listConnections, probe latency for a single upstream synchronously via testUpstreamLatency or across all upstreams asynchronously via createLatencyTest and getLatencyTest, and read or replace a user's domain routing rules with listUserRules and replaceUserRules."
)

// Deps holds the domain dependencies and configuration for the program API.
type Deps struct {
	DB                  *sql.DB
	Core                *routing.Core
	Registry            *registry.ConnectionRegistry
	Hub                 *ws.Hub
	ProxyStatus         func() (running bool, proxyAddr string)
	TestAllLatency      func(ctx context.Context) ([]api.LatencyResult, error)
	TestUpstreamLatency func(ctx context.Context, upstreamID string) (*api.LatencyResult, error)

	Keys      apikit.Keys
	PublicURL string
	Logger    *slog.Logger

	// now overrides time.Now for tests.
	now func() time.Time
}

// Server hosts the program API HTTP surface on a dedicated listener.
type Server struct {
	deps    Deps
	api     huma.API
	handler http.Handler
	jobs    *latencyJobStore

	ln   net.Listener
	srv  *http.Server
	port int

	jobCtx    context.Context
	jobCancel context.CancelFunc
	jobWg     sync.WaitGroup
}

// New constructs a program API server ready to serve or Bind.
func New(deps Deps) *Server {
	if deps.Logger == nil {
		deps.Logger = slog.Default()
	}
	if deps.now == nil {
		deps.now = time.Now
	}
	publicURL := strings.TrimRight(strings.TrimSpace(deps.PublicURL), "/")
	if publicURL == "" {
		publicURL = fmt.Sprintf("http://127.0.0.1:%d", DefaultPort)
	}

	jobCtx, jobCancel := context.WithCancel(context.Background())
	s := &Server{
		deps:      deps,
		jobs:      newLatencyJobStore(deps.now),
		jobCtx:    jobCtx,
		jobCancel: jobCancel,
	}

	humaAPI, h := apikit.NewProgramAPI(apikit.Options{
		Title:       serviceTitle,
		Summary:     serviceSummary,
		Description: serviceDescription,
		PublicURL:   publicURL,
		Keys:        deps.Keys,
		Logger:      deps.Logger,
	})
	s.api = humaAPI
	s.handler = h
	s.registerRoutes()
	return s
}

// Handler returns the program API http.Handler (/v1/* and GET /openapi.json).
func (s *Server) Handler() http.Handler { return s.handler }

// Bind opens a TCP listener on addr (e.g. ":9091") and returns the bound port.
func (s *Server) Bind(addr string) (int, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return 0, err
	}
	s.ln = ln
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(p)
	s.port = port
	return port, nil
}

// Port returns the bound port after Bind.
func (s *Server) Port() int { return s.port }

// Serve runs the HTTP server until ctx is cancelled, then drains HTTP requests
// and cancels any in-flight asynchronous latency tests.
func (s *Server) Serve(ctx context.Context) error {
	s.srv = &http.Server{Handler: s.handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		s.jobCancel()
		shctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.srv.Shutdown(shctx)
	}()
	err := s.srv.Serve(s.ln)
	s.Close()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// Close cancels and waits for any in-flight background latency test goroutines.
func (s *Server) Close() {
	s.jobCancel()
	s.jobWg.Wait()
}

// --- schemas ---------------------------------------------------------------

// ProxyStatus reports the unified HTTP/SOCKS5 proxy listener state.
type ProxyStatus struct {
	Running   bool   `json:"running" doc:"Whether the unified HTTP/SOCKS5 proxy listener is currently running."`
	ProxyAddr string `json:"proxy_addr" doc:"Bound listen address (host:port) when running, or empty when stopped."`
}

type proxyStatusOutput struct {
	Body ProxyStatus
}

// Upstream describes an upstream proxy without exposing credentials or admin keys.
type Upstream struct {
	ID              string     `json:"id" doc:"Unique upstream proxy identifier."`
	Source          string     `json:"source" doc:"Origin of the upstream (webshare, manual, or default)."`
	ManualName      string     `json:"manual_name,omitempty" doc:"Operator-defined name for manual upstreams."`
	Host            string     `json:"host" doc:"Upstream proxy hostname or IP address (empty for the built-in default upstream)."`
	Port            int        `json:"port" doc:"Upstream proxy port (0 for the built-in default upstream)."`
	Protocol        string     `json:"protocol" doc:"Upstream protocol (http, https, or socks5)."`
	DisplayName     string     `json:"display_name" doc:"Human-readable label for the upstream proxy."`
	CountryCode     string     `json:"country_code" doc:"Two-letter country code when known."`
	CityName        string     `json:"city_name,omitempty" doc:"City name when known."`
	RecentlyFailing bool       `json:"recently_failing" doc:"Advisory flag indicating recent dial failures."`
	LastSeenAt      time.Time  `json:"last_seen_at" doc:"UTC timestamp (RFC 3339) when this upstream was last seen."`
	LastLatencyMS   *int       `json:"last_latency_ms,omitempty" doc:"Most recent latency probe in milliseconds, -1 if the last probe failed, or omitted if never tested."`
	LastLatencyAt   *time.Time `json:"last_latency_at,omitempty" doc:"UTC timestamp (RFC 3339) of the most recent latency probe."`
	UDPSupported    bool       `json:"udp_supported" doc:"Whether SOCKS5 UDP ASSOCIATE is supported on this upstream."`
	BindSupported   bool       `json:"bind_supported" doc:"Whether SOCKS5 BIND is supported on this upstream."`
}

type listUpstreamsInput struct {
	apikit.PageInput
}

type listUpstreamsOutput struct {
	Body apikit.Page[Upstream]
}

// Connection describes an active proxied connection.
type Connection struct {
	ID         uint64    `json:"id" doc:"Unique in-memory connection ID."`
	Username   string    `json:"username" doc:"Local username or upstream display name used to authenticate the connection."`
	UpstreamID string    `json:"upstream_id" doc:"ID of the upstream proxy serving this connection."`
	ClientAddr string    `json:"client_addr" doc:"Remote client address (host:port)."`
	Protocol   string    `json:"protocol" doc:"Proxy protocol (for example http, socks5, socks5-bind, or socks5-udp)."`
	Target     string    `json:"target" doc:"Target destination (host:port)."`
	Rule       string    `json:"rule,omitempty" doc:"Matched user domain rule, omitted when using the default route."`
	AcceptedAt time.Time `json:"accepted_at" doc:"UTC timestamp (RFC 3339) when the connection was accepted."`
	BytesIn    int64     `json:"bytes_in" doc:"Total bytes received from the upstream."`
	BytesOut   int64     `json:"bytes_out" doc:"Total bytes sent to the upstream."`
}

type listConnectionsInput struct {
	apikit.PageInput
}

type listConnectionsOutput struct {
	Body apikit.Page[Connection]
}

// LatencyResult is the outcome of probing one upstream proxy.
type LatencyResult struct {
	UpstreamID string `json:"upstream_id" doc:"ID of the probed upstream proxy."`
	OK         bool   `json:"ok" doc:"Whether the latency probe succeeded."`
	LatencyMS  int    `json:"latency_ms" doc:"Measured round-trip latency in milliseconds when ok is true; 0 when failed."`
}

// LatencyTest represents an asynchronous batch latency test across all upstreams.
type LatencyTest struct {
	ID          string           `json:"id" doc:"Latency test job ID."`
	Status      apikit.JobStatus `json:"status" doc:"Current job status (queued, running, succeeded, or failed)."`
	CreatedAt   time.Time        `json:"created_at" doc:"UTC timestamp (RFC 3339) when the job was created."`
	StartedAt   *time.Time       `json:"started_at,omitempty" doc:"UTC timestamp (RFC 3339) when probing started."`
	CompletedAt *time.Time       `json:"completed_at,omitempty" doc:"UTC timestamp (RFC 3339) when probing finished."`
	Results     []LatencyResult  `json:"results,omitempty" doc:"Per-upstream latency probe results, populated when status is succeeded."`
	Error       *apikit.JobError `json:"error,omitempty" doc:"Failure details, populated when status is failed."`
}

type getLatencyTestInput struct {
	ID string `path:"id" minLength:"1" doc:"Latency test job ID returned by createLatencyTest."`
}

type getLatencyTestOutput struct {
	Body LatencyTest
}

type testUpstreamLatencyInput struct {
	ID string `path:"id" minLength:"1" doc:"Upstream proxy ID."`
}

type testUpstreamLatencyOutput struct {
	Body LatencyResult
}

// UserRule is one per-domain routing rule for a local user.
type UserRule struct {
	Domain          string  `json:"domain" doc:"Normalized target domain or IP matched by this rule."`
	UpstreamProxyID *string `json:"upstream_proxy_id" doc:"Target upstream proxy ID, or null if the upstream was deleted (broken rule)."`
}

// UserRuleInput is one rule entry in a whole-set replacement request.
type UserRuleInput struct {
	Domain          string `json:"domain" minLength:"1" doc:"Target domain (or IP) to match; prefixes like *. or +. are normalized."`
	UpstreamProxyID string `json:"upstream_proxy_id" minLength:"1" doc:"Existing upstream proxy ID (including default)."`
}

type userRulesPathInput struct {
	Username string `path:"username" minLength:"1" doc:"Local username."`
}

type listUserRulesOutput struct {
	Body apikit.Page[UserRule]
}

type replaceUserRulesInput struct {
	Username string `path:"username" minLength:"1" doc:"Local username."`
	Body     struct {
		Rules []UserRuleInput `json:"rules" nullable:"false" doc:"Complete replacement set of domain routing rules for the user. Pass an empty array to clear all rules."`
	}
}

// ReplaceUserRulesResult reports the normalized active rules and affected connections.
type ReplaceUserRulesResult struct {
	Rules             []UserRule `json:"rules" doc:"Normalized domain routing rules now active for the user."`
	ClosedConnections int        `json:"closed_connections" doc:"Number of active connections closed because their route changed."`
}

type replaceUserRulesOutput struct {
	Body ReplaceUserRulesResult
}

// --- route registration ----------------------------------------------------

func (s *Server) registerRoutes() {
	huma.Register(s.api, huma.Operation{
		OperationID: "getProxyStatus",
		Method:      http.MethodGet,
		Path:        "/v1/proxy/status",
		Summary:     "Get unified proxy listener status",
		Description: "Returns whether the unified HTTP/SOCKS5 proxy listener is running and its bound listen address.",
	}, s.getProxyStatus)

	huma.Register(s.api, huma.Operation{
		OperationID: "listUpstreams",
		Method:      http.MethodGet,
		Path:        "/v1/upstreams",
		Summary:     "List upstream proxies",
		Description: "Returns a cursor-paginated list of configured upstream proxies (Webshare-synced, manual, and the built-in default upstream). Upstream credentials and Webshare API keys are never returned.",
		Errors:      []int{http.StatusUnprocessableEntity, http.StatusInternalServerError},
	}, s.listUpstreams)

	huma.Register(s.api, huma.Operation{
		OperationID: "listConnections",
		Method:      http.MethodGet,
		Path:        "/v1/connections",
		Summary:     "List active proxy connections",
		Description: "Returns a cursor-paginated snapshot of currently active proxied connections ordered by connection ID.",
		Errors:      []int{http.StatusUnprocessableEntity},
	}, s.listConnections)

	huma.Register(s.api, huma.Operation{
		OperationID:   "createLatencyTest",
		Method:        http.MethodPost,
		Path:          "/v1/latency-tests",
		Summary:       "Start a batch latency test for all upstreams",
		Description:   "Starts an asynchronous latency probe across all configured upstream proxies and persists the measurements. Poll the returned poll_url until status is succeeded or failed.",
		DefaultStatus: http.StatusAccepted,
		Errors:        []int{http.StatusInternalServerError},
	}, s.createLatencyTest)

	huma.Register(s.api, huma.Operation{
		OperationID: "getLatencyTest",
		Method:      http.MethodGet,
		Path:        "/v1/latency-tests/{id}",
		Summary:     "Get batch latency test status and results",
		Description: "Returns the status and results of an asynchronous batch latency test created by createLatencyTest. Job records are retained for at least 24 hours.",
	}, s.getLatencyTest)

	huma.Register(s.api, huma.Operation{
		OperationID: "testUpstreamLatency",
		Method:      http.MethodPost,
		Path:        "/v1/upstreams/{id}/latency-tests",
		Summary:     "Test latency for a single upstream proxy",
		Description: "Synchronously probes a single upstream proxy's round-trip latency and persists the measurement.",
		Errors:      []int{http.StatusInternalServerError},
	}, s.testUpstreamLatency)

	huma.Register(s.api, huma.Operation{
		OperationID: "listUserRules",
		Method:      http.MethodGet,
		Path:        "/v1/users/{username}/rules",
		Summary:     "List a user's domain routing rules",
		Description: "Returns all per-domain routing rules configured for the specified local user. An upstream_proxy_id of null indicates a broken rule whose target upstream was deleted.",
		Errors:      []int{http.StatusInternalServerError},
	}, s.listUserRules)

	huma.Register(s.api, huma.Operation{
		OperationID: "replaceUserRules",
		Method:      http.MethodPut,
		Path:        "/v1/users/{username}/rules",
		Summary:     "Replace a user's domain routing rules",
		Description: "Atomically replaces all per-domain routing rules for the specified local user, normalizes domains, and closes only active HTTP/SOCKS5 connections whose route changed.",
		Errors:      []int{http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusInternalServerError},
	}, s.replaceUserRules)
}

// --- handlers --------------------------------------------------------------

func (s *Server) getProxyStatus(_ context.Context, _ *struct{}) (*proxyStatusOutput, error) {
	out := &proxyStatusOutput{}
	if s.deps.ProxyStatus != nil {
		out.Body.Running, out.Body.ProxyAddr = s.deps.ProxyStatus()
	}
	return out, nil
}

type upstreamCursor struct {
	Source      string `json:"source"`
	CountryCode string `json:"country_code"`
	DisplayName string `json:"display_name"`
	ID          string `json:"id"`
}

func compareUpstreamKey(a, b upstreamCursor) int {
	if c := cmp.Compare(a.Source, b.Source); c != 0 {
		return c
	}
	if c := cmp.Compare(a.CountryCode, b.CountryCode); c != 0 {
		return c
	}
	if c := cmp.Compare(a.DisplayName, b.DisplayName); c != 0 {
		return c
	}
	return cmp.Compare(a.ID, b.ID)
}

func toUpstream(u model.UpstreamProxy) Upstream {
	var latencyAt *time.Time
	if u.LastLatencyAt != nil {
		t := u.LastLatencyAt.UTC()
		latencyAt = &t
	}
	return Upstream{
		ID:              u.ID,
		Source:          u.Source,
		ManualName:      u.ManualName,
		Host:            u.Host,
		Port:            u.Port,
		Protocol:        u.Protocol,
		DisplayName:     u.DisplayName,
		CountryCode:     u.CountryCode,
		CityName:        u.CityName,
		RecentlyFailing: u.RecentlyFailing,
		LastSeenAt:      u.LastSeenAt.UTC(),
		LastLatencyMS:   u.LastLatencyMS,
		LastLatencyAt:   latencyAt,
		UDPSupported:    repo.SupportsUDP(&u),
		BindSupported:   repo.SupportsBind(&u),
	}
}

func (s *Server) listUpstreams(ctx context.Context, in *listUpstreamsInput) (*listUpstreamsOutput, error) {
	var after *upstreamCursor
	if in.Cursor != "" {
		var cur upstreamCursor
		if err := apikit.DecodeCursor(in.Cursor, &cur); err != nil {
			return nil, err
		}
		if cur.ID == "" {
			return nil, apikit.Err(http.StatusUnprocessableEntity, "invalid_request", "Invalid cursor")
		}
		after = &cur
	}
	if s.deps.DB == nil {
		return nil, apikit.Err(http.StatusInternalServerError, "internal", "Database is not configured")
	}
	rows, err := repo.ListUpstreams(ctx, s.deps.DB)
	if err != nil {
		return nil, apikit.Err(http.StatusInternalServerError, "internal", "Failed to list upstreams")
	}

	slices.SortFunc(rows, func(a, b model.UpstreamProxy) int {
		return compareUpstreamKey(
			upstreamCursor{a.Source, a.CountryCode, a.DisplayName, a.ID},
			upstreamCursor{b.Source, b.CountryCode, b.DisplayName, b.ID},
		)
	})

	items := make([]Upstream, 0, in.Limit)
	hasMore := false
	for _, row := range rows {
		key := upstreamCursor{row.Source, row.CountryCode, row.DisplayName, row.ID}
		if after != nil && compareUpstreamKey(key, *after) <= 0 {
			continue
		}
		if len(items) == in.Limit {
			hasMore = true
			break
		}
		items = append(items, toUpstream(row))
	}

	var nextCursor *string
	if hasMore {
		last := items[len(items)-1]
		encoded := apikit.EncodeCursor(upstreamCursor{
			Source:      last.Source,
			CountryCode: last.CountryCode,
			DisplayName: last.DisplayName,
			ID:          last.ID,
		})
		nextCursor = &encoded
	}

	return &listUpstreamsOutput{
		Body: apikit.Page[Upstream]{
			Items:      items,
			NextCursor: nextCursor,
			HasMore:    hasMore,
		},
	}, nil
}

type connectionCursor struct {
	LastID uint64 `json:"last_id"`
}

func (s *Server) listConnections(_ context.Context, in *listConnectionsInput) (*listConnectionsOutput, error) {
	var afterID uint64
	if in.Cursor != "" {
		var cur connectionCursor
		if err := apikit.DecodeCursor(in.Cursor, &cur); err != nil {
			return nil, err
		}
		if cur.LastID == 0 {
			return nil, apikit.Err(http.StatusUnprocessableEntity, "invalid_request", "Invalid cursor")
		}
		afterID = cur.LastID
	}

	var snaps []registry.Snapshot
	if s.deps.Registry != nil {
		snaps = s.deps.Registry.SnapshotAll()
	}
	slices.SortFunc(snaps, func(a, b registry.Snapshot) int {
		return cmp.Compare(a.ID, b.ID)
	})

	items := make([]Connection, 0, in.Limit)
	hasMore := false
	for _, c := range snaps {
		if afterID > 0 && c.ID <= afterID {
			continue
		}
		if len(items) == in.Limit {
			hasMore = true
			break
		}
		items = append(items, Connection{
			ID:         c.ID,
			Username:   c.Username,
			UpstreamID: c.UpstreamID,
			ClientAddr: c.ClientAddr,
			Protocol:   c.Protocol,
			Target:     c.Target,
			Rule:       c.Rule,
			AcceptedAt: c.AcceptedAt.UTC(),
			BytesIn:    c.BytesIn,
			BytesOut:   c.BytesOut,
		})
	}

	var nextCursor *string
	if hasMore {
		encoded := apikit.EncodeCursor(connectionCursor{LastID: items[len(items)-1].ID})
		nextCursor = &encoded
	}

	return &listConnectionsOutput{
		Body: apikit.Page[Connection]{
			Items:      items,
			NextCursor: nextCursor,
			HasMore:    hasMore,
		},
	}, nil
}

func (s *Server) createLatencyTest(_ context.Context, _ *struct{}) (*apikit.Accepted, error) {
	if s.deps.TestAllLatency == nil {
		return nil, apikit.Err(http.StatusInternalServerError, "internal", "Latency test is not configured")
	}
	id := s.jobs.create()
	testFn := s.deps.TestAllLatency
	s.jobWg.Add(1)
	go func() {
		defer s.jobWg.Done()
		s.jobs.markRunning(id)
		ctx, cancel := context.WithTimeout(s.jobCtx, jobMaxRuntime)
		defer cancel()
		results, err := testFn(ctx)
		if err != nil {
			s.jobs.markFailed(id, err)
			return
		}
		s.jobs.markSucceeded(id, results)
	}()
	return apikit.NewAccepted(id, apikit.JobQueued, "/v1/latency-tests/"+id, jobRetryAfter), nil
}

func (s *Server) getLatencyTest(_ context.Context, in *getLatencyTestInput) (*getLatencyTestOutput, error) {
	job, ok := s.jobs.get(in.ID)
	if !ok {
		return nil, apikit.Err(http.StatusNotFound, "not_found", "Latency test not found")
	}
	return &getLatencyTestOutput{Body: *job}, nil
}

func (s *Server) testUpstreamLatency(ctx context.Context, in *testUpstreamLatencyInput) (*testUpstreamLatencyOutput, error) {
	if s.deps.TestUpstreamLatency == nil {
		return nil, apikit.Err(http.StatusInternalServerError, "internal", "Latency test is not configured")
	}
	res, err := s.deps.TestUpstreamLatency(ctx, in.ID)
	if err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return nil, apikit.Err(http.StatusNotFound, "not_found", "Upstream not found")
		}
		return nil, apikit.Err(http.StatusInternalServerError, "internal", "Latency test failed")
	}
	return &testUpstreamLatencyOutput{
		Body: LatencyResult{
			UpstreamID: res.UpstreamID,
			OK:         res.OK,
			LatencyMS:  res.LatencyMS,
		},
	}, nil
}

func toUserRules(rules []model.UserRule) []UserRule {
	out := make([]UserRule, 0, len(rules))
	for _, r := range rules {
		out = append(out, UserRule{
			Domain:          r.Domain,
			UpstreamProxyID: r.UpstreamProxyID,
		})
	}
	return out
}

func (s *Server) listUserRules(ctx context.Context, in *userRulesPathInput) (*listUserRulesOutput, error) {
	if s.deps.DB == nil {
		return nil, apikit.Err(http.StatusInternalServerError, "internal", "Database is not configured")
	}
	if _, err := repo.GetLocalUser(ctx, s.deps.DB, in.Username); err != nil {
		if errors.Is(err, repo.ErrNotFound) {
			return nil, apikit.Err(http.StatusNotFound, "not_found", "User not found")
		}
		return nil, apikit.Err(http.StatusInternalServerError, "internal", "Failed to load user")
	}
	all, err := repo.ListUserRules(ctx, s.deps.DB)
	if err != nil {
		return nil, apikit.Err(http.StatusInternalServerError, "internal", "Failed to list user rules")
	}
	return &listUserRulesOutput{
		Body: apikit.Page[UserRule]{
			Items:      toUserRules(all[in.Username]),
			NextCursor: nil,
			HasMore:    false,
		},
	}, nil
}

func (s *Server) replaceUserRules(ctx context.Context, in *replaceUserRulesInput) (*replaceUserRulesOutput, error) {
	if s.deps.Core == nil {
		return nil, apikit.Err(http.StatusInternalServerError, "internal", "Routing core is not configured")
	}
	specs := make([]model.UserRule, 0, len(in.Body.Rules))
	seen := make(map[string]struct{}, len(in.Body.Rules))
	for _, rule := range in.Body.Rules {
		domain, err := routing.NormalizeRuleDomain(rule.Domain)
		if err != nil {
			return nil, apikit.Err(http.StatusUnprocessableEntity, "invalid_request", fmt.Sprintf("Invalid rule domain %q", rule.Domain))
		}
		if _, dup := seen[domain]; dup {
			return nil, apikit.Err(http.StatusUnprocessableEntity, "invalid_request", fmt.Sprintf("Duplicate rule domain %q", domain))
		}
		seen[domain] = struct{}{}
		if rule.UpstreamProxyID == "" {
			return nil, apikit.Err(http.StatusUnprocessableEntity, "invalid_request", fmt.Sprintf("Rule %q has no upstream", domain))
		}
		upID := rule.UpstreamProxyID
		specs = append(specs, model.UserRule{
			Username:        in.Username,
			Domain:          domain,
			UpstreamProxyID: &upID,
		})
	}

	_, newUser, err := s.deps.Core.SwapUserRules(ctx, in.Username, specs)
	if err != nil {
		switch {
		case errors.Is(err, repo.ErrNotFound):
			return nil, apikit.Err(http.StatusNotFound, "not_found", "User not found")
		case errors.Is(err, routing.ErrUnknownRuleUpstream):
			return nil, apikit.Err(http.StatusUnprocessableEntity, "invalid_request", "Rule upstream not found")
		default:
			return nil, apikit.Err(http.StatusInternalServerError, "internal", "Failed to update user rules")
		}
	}

	closed := 0
	if s.deps.Registry != nil {
		closed = s.deps.Registry.CloseWhere(in.Username, func(c registry.Snapshot) bool {
			if c.Protocol != "http" && c.Protocol != "socks5" {
				return false
			}
			id, rule, ok := newUser.RouteFor(routing.TargetHost(c.Target))
			return !ok || id != c.UpstreamID || (rule == "") != (c.Rule == "")
		})
	}
	out := toUserRules(specs)
	if s.deps.Hub != nil {
		s.deps.Hub.Broadcast("rules_changed", map[string]any{
			"username":           in.Username,
			"rules":              out,
			"closed_connections": closed,
		})
	}

	return &replaceUserRulesOutput{
		Body: ReplaceUserRulesResult{
			Rules:             out,
			ClosedConnections: closed,
		},
	}, nil
}
