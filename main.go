package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	neturl "net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Config represents the application configuration loaded from JSON.
type Config struct {
	Master           ServerConfig `json:"master"`
    Replicas         []ServerConfig `json:"replicas"`
	RefreshInterval  string       `json:"refresh_interval"`
	LogLevel         string       `json:"log_level"`
	LogFile          string       `json:"log_file"`
	DryRun           bool         `json:"dry_run"`
}

// ServerConfig holds connection details for a single Pi-hole instance.
type ServerConfig struct {
	Hostname            string `json:"hostname"`
	Password            string `json:"password"`
	AuthScheme          string `json:"auth_scheme"`           // typically "https"
	HostsScheme         string `json:"hosts_scheme"`          // typically "http" (per your testing)
    HostsEndpoint       string `json:"hosts_endpoint"`        // default: /api/config/dns/hosts
	InsecureSkipVerify  bool   `json:"insecure_skip_verify"`  // set true if using self-signed certs
	RequestTimeoutSec   int    `json:"request_timeout_seconds"`
}

// SessionTokens contains auth tokens needed for subsequent API calls.
type SessionTokens struct {
	SID  string
	CSRF string
    ExpiresAt time.Time
}

// HostRecord represents a single local DNS record (host entry).
// API fields vary across versions; we parse flexibly from maps.
type HostRecord struct {
	ID      string
	Domain  string
	IP      string
	Comment string
	Enabled bool
}

// Log levels
const (
	levelError = 0
	levelWarn  = 1
	levelInfo  = 2
	levelDebug = 3
)

var currentLogLevel int32 = levelInfo

func main() {
    var (
        configPath = flag.String("config", "config.json", "Path to configuration file")
        runOnce    = flag.Bool("runonce", false, "Run a single sync then exit")
        helpFlag   = flag.Bool("help", false, "Show usage help")
        helpShort  = flag.Bool("h", false, "Show usage help (short)")
    )

    flag.Usage = func() {
        exe := filepath.Base(os.Args[0])
        fmt.Fprintf(os.Stderr, "Usage: %s [options]\n\n", exe)
        fmt.Fprintf(os.Stderr, "Options:\n")
        flag.PrintDefaults()
        fmt.Fprintf(os.Stderr, "\nExamples:\n")
        fmt.Fprintf(os.Stderr, "  %s -config /etc/pihole-sync/config.json\n", exe)
        fmt.Fprintf(os.Stderr, "  %s -config ./config.json -runonce -v\n", exe)
    }

    flag.Parse()

    if *helpFlag || *helpShort {
        flag.Usage()
        return
    }

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}

	setupLogging(cfg)
	setLogLevel(cfg.LogLevel)

	refreshEvery := parseDurationDefault(cfg.RefreshInterval, 60*time.Second)
	logf(levelInfo, "starting pihole-sync; refresh interval: %s", refreshEvery)

    // Graceful shutdown handling
    sigCh := make(chan os.Signal, 2)
    signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()

    // Session manager persists SIDs across ticks
    sessionMgr := NewSessionManager()

	// Protect against overlapping ticks
	var syncing int32

    doSync := func() {
		if !atomic.CompareAndSwapInt32(&syncing, 0, 1) {
			logf(levelDebug, "sync already in progress; skipping tick")
			return
		}
		defer atomic.StoreInt32(&syncing, 0)

        if err := syncOnce(ctx, cfg, sessionMgr); err != nil {
			logf(levelError, "sync error: %v", err)
		}
	}

    // Immediate sync on start
    doSync()

    if *runOnce {
        // Best-effort cleanup before exit
        cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), 5*time.Second)
        sessionMgr.Cleanup(cleanupCtx, cfg)
        cancelCleanup()
        logf(levelInfo, "runonce completed; exiting")
        return
    }

	ticker := time.NewTicker(refreshEvery)
	defer ticker.Stop()

    for {
        select {
        case sig := <-sigCh:
            logf(levelInfo, "received signal %s; revoking sessions and exiting", sig.String())
            // Best-effort cleanup with timeout
            cleanupCtx, cancelCleanup := context.WithTimeout(context.Background(), 5*time.Second)
            sessionMgr.Cleanup(cleanupCtx, cfg)
            cancelCleanup()
            return
        case <-ticker.C:
            doSync()
        case <-ctx.Done():
            // Fallback
            logf(levelInfo, "context cancelled; exiting")
            return
        }
    }
}

func loadConfig(path string) (Config, error) {
	var cfg Config
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	// Fill defaults
	if cfg.Master.AuthScheme == "" {
		cfg.Master.AuthScheme = "https"
	}
	if cfg.Master.HostsScheme == "" {
		cfg.Master.HostsScheme = "http"
	}
    if cfg.Master.HostsEndpoint == "" {
        cfg.Master.HostsEndpoint = "/api/config/dns/hosts"
    }
	if cfg.Master.RequestTimeoutSec <= 0 {
		cfg.Master.RequestTimeoutSec = 15
	}
    for i := range cfg.Replicas {
        if cfg.Replicas[i].AuthScheme == "" {
            cfg.Replicas[i].AuthScheme = "https"
        }
        if cfg.Replicas[i].HostsScheme == "" {
            cfg.Replicas[i].HostsScheme = "http"
        }
        if cfg.Replicas[i].HostsEndpoint == "" {
            cfg.Replicas[i].HostsEndpoint = "/api/config/dns/hosts"
        }
        if cfg.Replicas[i].RequestTimeoutSec <= 0 {
            cfg.Replicas[i].RequestTimeoutSec = 15
        }
    }
	return cfg, nil
}

func setupLogging(cfg Config) {
	if cfg.LogFile == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(cfg.LogFile), 0o755); err != nil {
		log.Printf("warning: cannot create log directory: %v", err)
		return
	}
	f, err := os.OpenFile(cfg.LogFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Printf("warning: cannot open log file: %v", err)
		return
	}
	log.SetOutput(f)
}

func setLogLevel(lvl string) {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "debug":
		atomic.StoreInt32(&currentLogLevel, levelDebug)
	case "info", "":
		atomic.StoreInt32(&currentLogLevel, levelInfo)
	case "warn", "warning":
		atomic.StoreInt32(&currentLogLevel, levelWarn)
	case "err", "error":
		atomic.StoreInt32(&currentLogLevel, levelError)
	default:
		atomic.StoreInt32(&currentLogLevel, levelInfo)
	}
}

func logf(minLevel int, format string, args ...any) {
	if int(atomic.LoadInt32(&currentLogLevel)) >= minLevel {
		log.Printf(format, args...)
	}
}

func isDebugEnabled() bool {
    return int(atomic.LoadInt32(&currentLogLevel)) >= levelDebug
}

func parseDurationDefault(s string, def time.Duration) time.Duration {
	if strings.TrimSpace(s) == "" {
		return def
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return def
	}
	return d
}

func syncOnce(ctx context.Context, cfg Config, sm *SessionManager) error {
    masterClient := newHTTPClient(cfg.Master)

    masterHosts, err := fetchHosts(ctx, masterClient, cfg.Master, sm)
    if err != nil {
        return fmt.Errorf("fetch master hosts failed: %w", err)
    }

    if len(cfg.Replicas) == 0 {
        logf(levelWarn, "no replicas configured; nothing to sync")
        return nil
    }

    var overallErr error
    for _, replica := range cfg.Replicas {
        replicaClient := newHTTPClient(replica)

        replicaHosts, err := fetchHosts(ctx, replicaClient, replica, sm)
        if err != nil {
            logf(levelError, "replica %s fetch hosts failed: %v", replica.Hostname, err)
            overallErr = err
            continue
        }

        changes := computeChanges(masterHosts, replicaHosts)
        if len(changes) == 0 {
            logf(levelInfo, "replica %s is up to date", replica.Hostname)
            continue
        }

        if cfg.DryRun {
            for _, c := range changes {
                logChange(replica.Hostname, "DRYRUN", c)
            }
            logf(levelInfo, "replica %s dry-run: %d changes would be applied", replica.Hostname, len(changes))
            continue
        }

        applied := 0
        for _, c := range changes {
            switch c.Action {
            case "delete":
                if err := deleteHost(ctx, replicaClient, replica, sm, c.ReplicaRecord); err != nil {
                    logf(levelError, "replica %s delete failed for %s: %v", replica.Hostname, c.Key, err)
                    continue
                }
                logChange(replica.Hostname, "DELETE", c)
                applied++
            case "add", "update":
                if err := upsertHost(ctx, replicaClient, replica, sm, c.MasterRecord); err != nil {
                    logf(levelError, "replica %s %s failed for %s: %v", replica.Hostname, strings.ToUpper(c.Action), c.Key, err)
                    continue
                }
                logChange(replica.Hostname, strings.ToUpper(c.Action), c)
                applied++
            default:
                logf(levelWarn, "replica %s unknown change action %q for %s", replica.Hostname, c.Action, c.Key)
            }
        }
        logf(levelInfo, "replica %s applied %d/%d changes", replica.Hostname, applied, len(changes))
    }
    return overallErr
}

func newHTTPClient(sc ServerConfig) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: sc.InsecureSkipVerify},
	}
	to := time.Duration(sc.RequestTimeoutSec) * time.Second
	if to <= 0 {
		to = 15 * time.Second
	}
	return &http.Client{Transport: transport, Timeout: to}
}

func authenticate(ctx context.Context, client *http.Client, sc ServerConfig) (SessionTokens, error) {
	url := fmt.Sprintf("%s://%s/api/auth", sc.AuthScheme, sc.Hostname)
	body := map[string]string{"password": sc.Password}
	payload, _ := json.Marshal(body)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(string(payload)))
	if err != nil {
		return SessionTokens{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return SessionTokens{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return SessionTokens{}, fmt.Errorf("auth HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}

    var decoded any
    if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
		return SessionTokens{}, fmt.Errorf("auth decode: %w", err)
	}

    sid := extractString(decoded, []string{"sid", "session_sid", "session.sid"})
    csrf := extractString(decoded, []string{"csrf", "csrf_token", "session.csrf", "session.csrf_token"})
	if sid == "" {
		// Try response headers as a fallback
		sid = resp.Header.Get("X-FTL-SID")
	}
	if csrf == "" {
		csrf = resp.Header.Get("X-FTL-CSRF")
	}
	if sid == "" {
		return SessionTokens{}, errors.New("auth succeeded but no SID found in response")
	}
    // Determine expiry if provided by API (e.g., validity seconds or absolute expiry)
    var expiresAt time.Time
    if exp, ok := extractExpiry(decoded); ok {
        // small safety margin
        expiresAt = exp.Add(-10 * time.Second)
    }
    logf(levelDebug, "authenticated to %s; sid len=%d, csrf len=%d, expiry_set=%t", sc.Hostname, len(sid), len(csrf), !expiresAt.IsZero())
    return SessionTokens{SID: sid, CSRF: csrf, ExpiresAt: expiresAt}, nil
}

func fetchHosts(ctx context.Context, client *http.Client, sc ServerConfig, sm *SessionManager) ([]HostRecord, error) {
    url := buildHostsURL(sc)
    // First try with cached tokens
    resp, err := doAuthedRequest(ctx, client, sc, sm, http.MethodGet, url, nil)
    if err != nil {
        return nil, err
    }
    defer resp.Body.Close()
    if resp.StatusCode < 200 || resp.StatusCode >= 300 {
        errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
        return nil, fmt.Errorf("hosts GET HTTP %d for %s: %s", resp.StatusCode, url, strings.TrimSpace(string(errBody)))
    }

    var decoded any
    if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
        return nil, err
    }
    hosts := parseHostList(decoded)
    if isDebugEnabled() {
        logf(levelDebug, "fetched %d host records from %s via %s", len(hosts), sc.Hostname, url)
        for _, h := range hosts {
            logf(levelDebug, "source=%s host id=%s domain=%s ip=%s enabled=%t comment=%q", sc.Hostname, h.ID, h.Domain, h.IP, h.Enabled, h.Comment)
        }
    }
    if len(hosts) > 0 {
        return hosts, nil
    }

    // Fallback: try alternate endpoints and shapes if first attempt produced zero hosts
    if isDebugEnabled() {
        // log raw decoded top-level keys for diagnostics
        if m, ok := decoded.(map[string]any); ok {
            keys := make([]string, 0, len(m))
            for k := range m { keys = append(keys, k) }
            logf(levelDebug, "no hosts parsed from %s; top-level keys: %s", url, strings.Join(keys, ","))
        } else {
            logf(levelDebug, "no hosts parsed from %s; response type: %T", url, decoded)
        }
    }

    return fetchHostsAlternate(ctx, client, sc, sm)
}

func buildHostsURL(sc ServerConfig) string {
    endpoint := sc.HostsEndpoint
    if endpoint == "" {
        endpoint = "/api/config/dns/hosts"
    }
    if strings.HasPrefix(endpoint, "http://") || strings.HasPrefix(endpoint, "https://") {
        return endpoint
    }
    if !strings.HasPrefix(endpoint, "/") {
        endpoint = "/" + endpoint
    }
    return fmt.Sprintf("%s://%s%s", sc.HostsScheme, sc.Hostname, endpoint)
}

// fetchHostsAlternate tries a list of known/likely endpoints and query variations.
func fetchHostsAlternate(ctx context.Context, client *http.Client, sc ServerConfig, sm *SessionManager) ([]HostRecord, error) {
    candidates := []string{
        "/api/config/dns/hosts",
        "/api/config/dns/custom_dns",
        "/api/config/dns/records",
        "/api/dns/hosts",
        "/admin/api.php?list=localdns", // legacy
    }
    qVariants := []string{"", "?all=true"}
    for _, ep := range candidates {
        for _, q := range qVariants {
            sc2 := sc
            sc2.HostsEndpoint = ep + q
            url := buildHostsURL(sc2)
            resp, err := doAuthedRequest(ctx, client, sc2, sm, http.MethodGet, url, nil)
            if err != nil {
                continue
            }
            if resp.StatusCode < 200 || resp.StatusCode >= 300 {
                io.Copy(io.Discard, resp.Body)
                resp.Body.Close()
                continue
            }
            var decoded any
            if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
                resp.Body.Close()
                continue
            }
            resp.Body.Close()
            hosts := parseHostList(decoded)
            if len(hosts) > 0 {
                if isDebugEnabled() {
                    logf(levelDebug, "alternate endpoint returned %d hosts: %s", len(hosts), url)
                }
                return hosts, nil
            }
        }
    }
    return []HostRecord{}, nil
}

func upsertHost(ctx context.Context, client *http.Client, sc ServerConfig, sm *SessionManager, r HostRecord) error {
    // 1) Try RESTful path style first: /api/config/dns/hosts/{ip%20domain}
    if resp, pathURL, err := hostsPathRequest(ctx, client, sc, sm, http.MethodPut, r); err == nil {
        defer resp.Body.Close()
        if resp.StatusCode >= 200 && resp.StatusCode < 300 {
            return nil
        }
        errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
        logf(levelDebug, "hosts path PUT failed %d for %s: %s", resp.StatusCode, pathURL, strings.TrimSpace(string(errBody)))
    }

    url := fmt.Sprintf("%s://%s/api/config/dns/hosts", sc.HostsScheme, sc.Hostname)
	payload := map[string]any{
		"domain":  r.Domain,
		"name":    r.Domain,   // provide both for compatibility
		"hostname": r.Domain,
		"ip":      r.IP,
		"address": r.IP,
		"comment": r.Comment,
		"enabled": r.Enabled,
	}
	if r.ID != "" {
		payload["id"] = r.ID
		payload["_id"] = r.ID
	}
    b, _ := json.Marshal(payload)
    resp, err := doAuthedRequest(ctx, client, sc, sm, http.MethodPut, url, b)
    if err != nil {
        return err
    }
    defer resp.Body.Close()
    if resp.StatusCode < 200 || resp.StatusCode >= 300 {
        errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
        if resp.StatusCode == http.StatusNotFound {
            // Fallback to config-level write
            io.Copy(io.Discard, resp.Body)
            resp.Body.Close()
            if err := applyViaConfigWrite(ctx, client, sc, sm, r, true); err == nil {
                return nil
            } else {
                return fmt.Errorf("hosts PUT HTTP 404 for %s; config-write fallback failed: %v; body=%s", url, err, strings.TrimSpace(string(errBody)))
            }
        }
        return fmt.Errorf("hosts PUT HTTP %d for %s (payload domain=%s ip=%s): %s", resp.StatusCode, url, r.Domain, r.IP, strings.TrimSpace(string(errBody)))
    }
	return nil
}

func deleteHost(ctx context.Context, client *http.Client, sc ServerConfig, sm *SessionManager, r HostRecord) error {
    // 1) Try RESTful path style first: /api/config/dns/hosts/{ip%20domain}
    if resp, pathURL, err := hostsPathRequest(ctx, client, sc, sm, http.MethodDelete, r); err == nil {
        defer resp.Body.Close()
        if resp.StatusCode >= 200 && resp.StatusCode < 300 {
            return nil
        }
        errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
        logf(levelDebug, "hosts path DELETE failed %d for %s: %s", resp.StatusCode, pathURL, strings.TrimSpace(string(errBody)))
    }
    url := fmt.Sprintf("%s://%s/api/config/dns/hosts", sc.HostsScheme, sc.Hostname)
	// Provide multiple identifiers to maximize compatibility
	payload := map[string]any{
		"id":       r.ID,
		"_id":      r.ID,
		"domain":   r.Domain,
		"name":     r.Domain,
		"hostname": r.Domain,
		"ip":       r.IP,
		"address":  r.IP,
	}
    b, _ := json.Marshal(payload)
    resp, err := doAuthedRequest(ctx, client, sc, sm, http.MethodDelete, url, b)
    if err != nil {
        return err
    }
    defer resp.Body.Close()
    if resp.StatusCode < 200 || resp.StatusCode >= 300 {
        errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
        if resp.StatusCode == http.StatusNotFound {
            // Fallback to config-level write
            io.Copy(io.Discard, resp.Body)
            resp.Body.Close()
            if err := applyViaConfigWrite(ctx, client, sc, sm, r, false); err == nil {
                return nil
            } else {
                return fmt.Errorf("hosts DELETE HTTP 404 for %s; config-write fallback failed: %v; body=%s", url, err, strings.TrimSpace(string(errBody)))
            }
        }
        return fmt.Errorf("hosts DELETE HTTP %d for %s (payload domain=%s ip=%s): %s", resp.StatusCode, url, r.Domain, r.IP, strings.TrimSpace(string(errBody)))
    }
	return nil
}

// hostsPathRequest executes PUT/DELETE to /api/config/dns/hosts/{ip%20domain}
func hostsPathRequest(ctx context.Context, client *http.Client, sc ServerConfig, sm *SessionManager, method string, r HostRecord) (*http.Response, string, error) {
    base := buildHostsURL(sc)
    base = strings.TrimRight(base, "/")
    record := fmt.Sprintf("%s %s", r.IP, r.Domain)
    // Python example used quote_plus then replaced + with %20. PathEscape yields %20 directly for spaces.
    recordEnc := neturl.PathEscape(record)
    url := base + "/" + recordEnc
    resp, err := doAuthedRequest(ctx, client, sc, sm, method, url, nil)
    if err != nil {
        return nil, url, err
    }
    return resp, url, nil
}

func addFTLHeaders(req *http.Request, t SessionTokens) {
	if t.SID != "" {
		req.Header.Set("X-FTL-SID", t.SID)
	}
	if t.CSRF != "" {
		req.Header.Set("X-FTL-CSRF", t.CSRF)
	}
}

// applyViaConfigWrite falls back to posting full config changes for hosts when granular endpoints are unavailable.
// It fetches current hosts, merges the change, and sends a config write.
func applyViaConfigWrite(ctx context.Context, client *http.Client, sc ServerConfig, sm *SessionManager, r HostRecord, addOrUpdate bool) error {
    // 1) fetch existing hosts via the same path we used
    current, err := fetchHosts(ctx, client, sc, sm)
    if err != nil {
        return fmt.Errorf("fetch for fallback failed: %w", err)
    }
    // 2) build hosts strings like "<ip> <domain>"
    kv := make(map[string]struct{})
    for _, h := range current {
        kv[h.IP+" "+h.Domain] = struct{}{}
    }
    key := r.IP + " " + r.Domain
    if addOrUpdate {
        kv[key] = struct{}{}
    } else {
        delete(kv, key)
    }
    // 3) flatten back to array
    var hostsArr []string
    for k := range kv {
        hostsArr = append(hostsArr, k)
    }
    // 4) construct config body: {"config":{"dns":{"hosts":[...]}}}
    body := map[string]any{
        "config": map[string]any{
            "dns": map[string]any{
                "hosts": hostsArr,
            },
        },
    }
    b, _ := json.Marshal(body)
    url := fmt.Sprintf("%s://%s/api/config", sc.HostsScheme, sc.Hostname)
    resp, err := doAuthedRequest(ctx, client, sc, sm, http.MethodPut, url, b)
    if err != nil {
        return err
    }
    defer resp.Body.Close()
    if resp.StatusCode < 200 || resp.StatusCode >= 300 {
        errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))
        return fmt.Errorf("config PUT HTTP %d for %s: %s", resp.StatusCode, url, strings.TrimSpace(string(errBody)))
    }
    return nil
}

// SessionManager caches and reuses SIDs per hostname, and can revoke on shutdown.
type SessionManager struct {
    mu      sync.Mutex
    tokens  map[string]SessionTokens // key: hostname
}

func NewSessionManager() *SessionManager {
    return &SessionManager{tokens: make(map[string]SessionTokens)}
}

// get ensures a valid token for the given server, re-authing if missing or expired.
func (sm *SessionManager) get(ctx context.Context, client *http.Client, sc ServerConfig) (SessionTokens, error) {
    sm.mu.Lock()
    tok, ok := sm.tokens[sc.Hostname]
    sm.mu.Unlock()

    if ok && tok.SID != "" && (tok.ExpiresAt.IsZero() || time.Now().Before(tok.ExpiresAt)) {
        logf(levelDebug, "reusing SID for %s", sc.Hostname)
        return tok, nil
    }

    // Authenticate and store
    newTok, err := authenticate(ctx, client, sc)
    if err != nil {
        return SessionTokens{}, err
    }
    logf(levelDebug, "obtained new SID for %s", sc.Hostname)
    // If API does not provide expiry, keep token until server rejects it.
    sm.mu.Lock()
    sm.tokens[sc.Hostname] = newTok
    sm.mu.Unlock()
    return newTok, nil
}

// invalidate removes cached token for server (e.g., on 401/403)
func (sm *SessionManager) invalidate(hostname string) {
    sm.mu.Lock()
    delete(sm.tokens, hostname)
    sm.mu.Unlock()
}

// Cleanup best-effort revokes all SIDs via DELETE /api/auth
func (sm *SessionManager) Cleanup(ctx context.Context, cfg Config) {
    sm.mu.Lock()
    // collect hosts to avoid holding lock during network calls
    hosts := make([]string, 0, 1+len(cfg.Replicas))
    if cfg.Master.Hostname != "" {
        hosts = append(hosts, cfg.Master.Hostname)
    }
    for _, r := range cfg.Replicas {
        if r.Hostname != "" {
            hosts = append(hosts, r.Hostname)
        }
    }
    tokensCopy := make(map[string]SessionTokens, len(sm.tokens))
    for h, t := range sm.tokens {
        tokensCopy[h] = t
    }
    sm.mu.Unlock()

    for _, host := range hosts {
        tok, ok := tokensCopy[host]
        if !ok || tok.SID == "" {
            continue
        }
        // Use master scheme by default; auth is under AuthScheme
        var sc ServerConfig
        if host == cfg.Master.Hostname {
            sc = cfg.Master
        } else {
            for _, r := range cfg.Replicas {
                if r.Hostname == host {
                    sc = r
                    break
                }
            }
        }
        client := newHTTPClient(sc)
        url := fmt.Sprintf("%s://%s/api/auth", sc.AuthScheme, sc.Hostname)
        req, err := http.NewRequestWithContext(ctx, http.MethodDelete, url, nil)
        if err != nil {
            continue
        }
        req.Header.Set("X-FTL-SID", tok.SID)
        resp, err := client.Do(req)
        if err != nil {
            continue
        }
        io.Copy(io.Discard, resp.Body)
        resp.Body.Close()
    }
}

// doAuthedRequest performs an HTTP request using cached SID/CSRF, reauthing once on 401/403.
func doAuthedRequest(ctx context.Context, client *http.Client, sc ServerConfig, sm *SessionManager, method, url string, body []byte) (*http.Response, error) {
    // ensure token
    tok, err := sm.get(ctx, client, sc)
    if err != nil {
        return nil, err
    }
    req, err := http.NewRequestWithContext(ctx, method, url, bytesReader(body))
    if err != nil {
        return nil, err
    }
    if body != nil {
        req.Header.Set("Content-Type", "application/json")
    }
    addFTLHeaders(req, tok)
    if isDebugEnabled() {
        logf(levelDebug, "request %s %s host=%s sid_len=%d csrf_present=%t", method, url, sc.Hostname, len(tok.SID), tok.CSRF != "")
    }
    resp, err := client.Do(req)
    if err != nil {
        return nil, err
    }
    if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
        return resp, nil
    }
    // 401/403 -> invalidate and retry once
    io.Copy(io.Discard, resp.Body)
    resp.Body.Close()
    sm.invalidate(sc.Hostname)
    tok, err = sm.get(ctx, client, sc)
    if err != nil {
        return nil, err
    }
    req, err = http.NewRequestWithContext(ctx, method, url, bytesReader(body))
    if err != nil {
        return nil, err
    }
    if body != nil {
        req.Header.Set("Content-Type", "application/json")
    }
    addFTLHeaders(req, tok)
    if isDebugEnabled() {
        logf(levelDebug, "retry %s %s host=%s sid_len=%d csrf_present=%t", method, url, sc.Hostname, len(tok.SID), tok.CSRF != "")
    }
    return client.Do(req)
}

// bytesReader returns an io.Reader for body or nil when empty
func bytesReader(b []byte) io.Reader {
    if b == nil || len(b) == 0 {
        return nil
    }
    return strings.NewReader(string(b))
}

// Change represents a single action to make replica match master
type Change struct {
	Action       string     // add | update | delete | DRYRUN
	Key          string
	MasterRecord HostRecord
	ReplicaRecord HostRecord
}

func computeChanges(master, replica []HostRecord) []Change {
	m := make(map[string]HostRecord)
	r := make(map[string]HostRecord)

	for _, h := range master {
		k := hostKey(h)
		m[k] = h
	}
	for _, h := range replica {
		k := hostKey(h)
		r[k] = h
	}

	var changes []Change
	// additions or updates
	for k, mh := range m {
		if rh, ok := r[k]; !ok {
			changes = append(changes, Change{Action: "add", Key: k, MasterRecord: mh})
		} else {
			if needsUpdate(mh, rh) {
				changes = append(changes, Change{Action: "update", Key: k, MasterRecord: mh, ReplicaRecord: rh})
			}
		}
	}
	// deletions
	for k, rh := range r {
		if _, ok := m[k]; !ok {
			changes = append(changes, Change{Action: "delete", Key: k, ReplicaRecord: rh})
		}
	}
	return changes
}

func hostKey(h HostRecord) string {
	// Use domain + ip so dual-stack records are distinct
	return strings.ToLower(strings.TrimSpace(h.Domain)) + "|" + strings.ToLower(strings.TrimSpace(h.IP))
}

func needsUpdate(a, b HostRecord) bool {
	// Same key implies same domain+IP; compare other fields
	if normalize(a.Comment) != normalize(b.Comment) {
		return true
	}
	if a.Enabled != b.Enabled {
		return true
	}
	return false
}

func normalize(s string) string { return strings.TrimSpace(s) }

func parseHostList(decoded any) []HostRecord {
	var out []HostRecord
	switch v := decoded.(type) {
	case []any:
        // Array can be of maps or strings
        if len(v) > 0 {
            switch v[0].(type) {
            case string:
                out = append(out, parseHostStringArray(v)...)
            default:
                for _, item := range v {
                    if hr, ok := parseHostRecord(item); ok {
                        out = append(out, hr)
                    }
                }
            }
        }
	case map[string]any:
		// Some APIs wrap the list, try common keys
        if arr, ok := tryArrayNested(v, []string{"data", "hosts", "records", "result", "config.dns.hosts"}); ok {
			for _, item := range arr {
                switch item.(type) {
                case string:
                    // Will be handled when we pass the full array to parseHostStringArray
                    // collect after the loop
                default:
                    if hr, ok := parseHostRecord(item); ok {
                        out = append(out, hr)
                    }
                }
            }
            // If the array is strings, parse them
            if len(arr) > 0 {
                if _, ok := arr[0].(string); ok {
                    out = append(out, parseHostStringArray(arr)...)
                }
			}
		}
	}
	return out
}

func tryArrayNested(m map[string]any, keys []string) ([]any, bool) {
    for _, k := range keys {
        if strings.Contains(k, ".") {
            if val, ok := getNested(m, k).([]any); ok {
                return val, true
            }
            continue
        }
        if val, ok := m[k]; ok {
            if arr, ok := val.([]any); ok {
                return arr, true
            }
        }
    }
    return nil, false
}

func parseHostRecord(item any) (HostRecord, bool) {
	m, ok := item.(map[string]any)
	if !ok {
		return HostRecord{}, false
	}
	id := getString(m, []string{"id", "_id", "uuid"})
	domain := getString(m, []string{"domain", "name", "hostname", "host"})
	ip := getString(m, []string{"ip", "address"})
	comment := getString(m, []string{"comment", "desc", "description"})
	enabled := getBool(m, []string{"enabled", "active"})
	if domain == "" || ip == "" {
		return HostRecord{}, false
	}
	return HostRecord{ID: id, Domain: domain, IP: ip, Comment: comment, Enabled: enabled}, true
}

// parseHostStringArray parses entries like "<ip> <domain> [alias ...]" into HostRecord(s)
func parseHostStringArray(arr []any) []HostRecord {
    var hosts []HostRecord
    for _, it := range arr {
        s, ok := it.(string)
        if !ok {
            continue
        }
        s = strings.TrimSpace(s)
        if s == "" {
            continue
        }
        parts := strings.Fields(s)
        if len(parts) < 2 {
            continue
        }
        ip := parts[0]
        for _, domain := range parts[1:] {
            domain = strings.TrimSpace(domain)
            if domain == "" {
                continue
            }
            hosts = append(hosts, HostRecord{Domain: domain, IP: ip, Enabled: true})
        }
    }
    return hosts
}

// getNested traverses a map by dot-separated path and returns the value
func getNested(m map[string]any, path string) any {
    cur := any(m)
    for _, p := range strings.Split(path, ".") {
        mm, ok := cur.(map[string]any)
        if !ok {
            return nil
        }
        v, ok := mm[p]
        if !ok {
            return nil
        }
        cur = v
    }
    return cur
}

func getString(m map[string]any, keys []string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch t := v.(type) {
			case string:
				return t
			case fmt.Stringer:
				return t.String()
			case float64:
				return fmt.Sprintf("%g", t)
			case json.Number:
				return t.String()
			case map[string]any:
				// support dot.notation like "session.sid"
				if strings.Contains(k, ".") {
					parts := strings.Split(k, ".")
					cur := m
					var val any
					for _, p := range parts {
						if vv, ok := cur[p]; ok {
							val = vv
							if mm, ok := vv.(map[string]any); ok {
								cur = mm
							} else {
								break
							}
						}
					}
					if s, ok := val.(string); ok {
						return s
					}
				}
			}
		}
		// support dot.notation directly on keys
		if strings.Contains(k, ".") {
			parts := strings.Split(k, ".")
			cur := m
			var val any
			for _, p := range parts {
				vv, ok := cur[p]
				if !ok {
					val = nil
					break
				}
				val = vv
				if mm, ok := vv.(map[string]any); ok {
					cur = mm
				}
			}
			if s, ok := val.(string); ok {
				return s
			}
		}
	}
	return ""
}

func getBool(m map[string]any, keys []string) bool {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch t := v.(type) {
			case bool:
				return t
			case float64:
				return t != 0
			case string:
				lt := strings.ToLower(strings.TrimSpace(t))
				return lt == "true" || lt == "1" || lt == "yes" || lt == "on"
			}
		}
	}
	return true // default to enabled if not specified
}

func logChange(target string, action string, c Change) {
	// single-row change log for easy parsing
	// format: ISO8601 action key domain ip enabled comment
	var domain, ip string
	var enabled bool
	if action == "DELETE" {
		domain = c.ReplicaRecord.Domain
		ip = c.ReplicaRecord.IP
		enabled = c.ReplicaRecord.Enabled
	} else {
		domain = c.MasterRecord.Domain
		ip = c.MasterRecord.IP
		enabled = c.MasterRecord.Enabled
	}
    comment := c.MasterRecord.Comment
	if comment == "" {
		comment = c.ReplicaRecord.Comment
	}
    // Info-level success line; relies on standard logger timestamp
    logf(levelInfo, "target=%s action=%s key=%s domain=%s ip=%s enabled=%t comment=%q", target, action, c.Key, domain, ip, enabled, comment)
}

// extractString pulls a string value from an arbitrary decoded JSON structure
// trying multiple keys and supporting dot.notation for nested maps.
func extractString(decoded any, keys []string) string {
    m, ok := decoded.(map[string]any)
    if !ok {
        return ""
    }
    for _, k := range keys {
        // support nested lookup like "session.sid"
        if strings.Contains(k, ".") {
            parts := strings.Split(k, ".")
            var cur any = m
            for _, p := range parts {
                mm, ok := cur.(map[string]any)
                if !ok {
                    cur = nil
                    break
                }
                v, ok := mm[p]
                if !ok {
                    cur = nil
                    break
                }
                cur = v
            }
            switch v := cur.(type) {
            case string:
                return v
            case float64:
                return fmt.Sprintf("%g", v)
            case json.Number:
                return v.String()
            }
            continue
        }
        if v, ok := m[k]; ok {
            switch t := v.(type) {
            case string:
                return t
            case float64:
                return fmt.Sprintf("%g", t)
            case json.Number:
                return t.String()
            case fmt.Stringer:
                return t.String()
            }
        }
    }
    return ""
}

// extractExpiry tries to locate an expiry or validity field and converts it to absolute time.
// Supported shapes:
// - validity: seconds from now (number or numeric string)
// - expires/expires_at/expiry/exp: unix seconds (>=1e9) or milliseconds (>=1e12), or RFC3339 string
func extractExpiry(decoded any) (time.Time, bool) {
    m, ok := decoded.(map[string]any)
    if !ok {
        return time.Time{}, false
    }
    // Candidate keys in priority order
    keys := []string{
        "validity", "session.validity",
        "expires_at", "expires", "expiry", "exp",
        "session.expires_at", "session.expires", "session.expiry", "session.exp",
    }
    for _, k := range keys {
        var val any
        if strings.Contains(k, ".") {
            val = getNested(m, k)
        } else {
            val = m[k]
        }
        if val == nil {
            continue
        }
        switch v := val.(type) {
        case float64:
            return interpretExpiryNumber(v)
        case json.Number:
            if f, err := v.Float64(); err == nil {
                return interpretExpiryNumber(f)
            }
        case string:
            s := strings.TrimSpace(v)
            if s == "" {
                continue
            }
            // Try RFC3339 first
            if t, err := time.Parse(time.RFC3339, s); err == nil {
                return t, true
            }
            // Try as integer
            if i, err := strconv.ParseInt(s, 10, 64); err == nil {
                return interpretExpiryInt(i)
            }
            // Try as float seconds
            if f, err := strconv.ParseFloat(s, 64); err == nil {
                return interpretExpiryNumber(f)
            }
        }
    }
    return time.Time{}, false
}

func interpretExpiryNumber(n float64) (time.Time, bool) {
    now := time.Now()
    // Heuristic: treat large values as timestamps
    if n >= 1e12 { // milliseconds since epoch
        sec := int64(n) / 1000
        return time.Unix(sec, 0), true
    }
    if n >= 1e9 { // seconds since epoch
        return time.Unix(int64(n), 0), true
    }
    if n > 0 { // seconds from now
        return now.Add(time.Duration(n * float64(time.Second))), true
    }
    return time.Time{}, false
}

func interpretExpiryInt(i int64) (time.Time, bool) {
    now := time.Now()
    if i >= 1e12 { // ms since epoch
        return time.Unix(i/1000, 0), true
    }
    if i >= 1e9 { // s since epoch
        return time.Unix(i, 0), true
    }
    if i > 0 { // seconds from now
        return now.Add(time.Duration(i) * time.Second), true
    }
    return time.Time{}, false
}
