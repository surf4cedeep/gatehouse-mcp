package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

type Status struct {
	BackendState   string `json:"backend_state"`
	AuthURL        string `json:"auth_url"`
	FQDN           string `json:"fqdn"`
	HostnameWanted string `json:"hostname_wanted"`
	HostnameActual string `json:"hostname_actual"`
	HasSuffix      bool   `json:"has_suffix"`
	HTTPSEnabled   bool   `json:"https_enabled"`
	FunnelEnabled  bool   `json:"funnel_enabled"`
	FunnelActive   bool   `json:"funnel_active"`
	FunnelError    string `json:"funnel_error"`
	PrivateActive  bool   `json:"private_active"`
	KeyExpiry      string `json:"key_expiry"`
	PublicURL      string `json:"public_url"`
	PrivateURL     string `json:"private_url"`
	RouteKind      string `json:"route_kind"`
	DerpRegion     string `json:"derp_region"`
	LastError      string `json:"last_error"`
}

func main() {
	stateDir := flag.String("state", "", "tsnet state directory")
	hostname := flag.String("hostname", "gatehouse", "tailnet node hostname")
	upstreamRaw := flag.String("upstream", "http://127.0.0.1:1934", "local Gatehouse core URL")
	ctlAddr := flag.String("ctl", "127.0.0.1:0", "local control HTTP bind address")
	flag.Parse()

	upstream, err := url.Parse(*upstreamRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid upstream: %v\n", err)
		os.Exit(2)
	}
	upHolder := NewUpstreamHolder(upstream)

	var mu sync.RWMutex
	st := Status{BackendState: "Starting", HostnameWanted: *hostname}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Local control server on 127.0.0.1
	ctlLn, err := net.Listen("tcp", *ctlAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ctl listen: %v\n", err)
		os.Exit(1)
	}
	ctlMux := http.NewServeMux()
	ctlMux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		snap := st
		mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(snap)
	})
	ctlMux.HandleFunc("/set-upstream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req struct {
			Upstream string `json:"upstream"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Upstream == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_upstream"}`))
			return
		}
		u, err := url.Parse(req.Upstream)
		if err != nil || u.Scheme != "http" || !strings.HasPrefix(u.Host, "127.0.0.1:") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"loopback_only"}`))
			return
		}
		upHolder.Set(u)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	ctlMux.HandleFunc("/stop", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
		go func() {
			time.Sleep(50 * time.Millisecond)
			cancel()
		}()
	})
	ctlSrv := &http.Server{Handler: ctlMux}
	go func() { _ = ctlSrv.Serve(ctlLn) }()

	// Announce control URL on stdout (1 JSON line) so the parent app connects immediately
	_ = json.NewEncoder(os.Stdout).Encode(map[string]string{
		"ctl": "http://" + ctlLn.Addr().String(),
	})

	// Embedded tsnet node (no embedded auth key: owner signs in via AuthURL)
	ts := &tsnet.Server{
		Hostname: *hostname,
		Dir:      *stateDir,
		Logf:     func(string, ...any) {}, // silent
	}
	if err := ts.Start(); err != nil {
		mu.Lock()
		st.BackendState = "Error"
		st.LastError = err.Error()
		mu.Unlock()
	}

	lc, lcErr := ts.LocalClient()
	if lcErr != nil {
		mu.Lock()
		st.LastError = lcErr.Error()
		mu.Unlock()
	}

	// Control endpoint to trigger a fresh interactive login URL on demand
	ctlMux.HandleFunc("/retry-login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if lc != nil {
			rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
			err := lc.StartLoginInteractive(rctx)
			rcancel()
			if err != nil {
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error()})
				return
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
	})

	// Watch IPN bus so BrowseToURL (Tailscale login URL) is captured immediately
	if lc != nil {
		go func() {
			wctx, wcancel := context.WithCancel(ctx)
			defer wcancel()
			watcher, err := lc.WatchIPNBus(wctx, ipn.NotifyInitialState|ipn.NotifyNoPrivateKeys)
			if err != nil {
				return
			}
			defer watcher.Close()
			for {
				n, err := watcher.Next()
				if err != nil {
					return
				}
				mu.Lock()
				if n.BrowseToURL != nil && *n.BrowseToURL != "" {
					st.AuthURL = *n.BrowseToURL
					if st.BackendState == "" || st.BackendState == "Starting" || st.BackendState == "NoState" {
						st.BackendState = "NeedsLogin"
					}
				}
				if n.State != nil {
					st.BackendState = n.State.String()
					if *n.State == ipn.Running {
						st.AuthURL = ""
					}
				}
				mu.Unlock()
			}
		}()
	}

	var funnelStarted, privateStarted bool
	var funnelSrv, privateSrv *http.Server

	startListeners := func() {
		if !privateStarted {
			privateStarted = true
			go func() {
				ln, err := ts.ListenTLS("tcp", ":8443")
				if err != nil {
					ln, err = ts.Listen("tcp", ":8080")
					if err != nil {
						return
					}
				}
				mu.Lock()
				st.PrivateActive = true
				mu.Unlock()
				privateSrv = &http.Server{Handler: NewDynamicReverseProxy(upHolder, "private", 80, 250*time.Millisecond)}
				_ = privateSrv.Serve(ln)
			}()
		}
		if !funnelStarted {
			funnelStarted = true
			go func() {
				ln, err := ts.ListenFunnel("tcp", ":443")
				if err != nil {
					mu.Lock()
					st.FunnelActive = false
					st.FunnelError = err.Error()
					mu.Unlock()
					funnelStarted = false
					return
				}
				mu.Lock()
				st.FunnelActive = true
				st.FunnelError = ""
				mu.Unlock()
				funnelSrv = &http.Server{Handler: NewDynamicReverseProxy(upHolder, "public", 80, 250*time.Millisecond)}
				_ = funnelSrv.Serve(ln)
			}()
		}
	}

	// Poll LocalAPI for real node status (auth URL, HTTPS, Funnel capability, key expiry)
	go func() {
		if lc == nil {
			return
		}
		var lastLoginKick time.Time
		tick := time.NewTicker(1200 * time.Millisecond)
		defer tick.Stop()
		for {
			sctx, scancel := context.WithTimeout(ctx, 2*time.Second)
			raw, err := lc.Status(sctx)
			scancel()
			if err == nil && raw != nil {
				needKick := false
				mu.Lock()
				st.BackendState = raw.BackendState
				if raw.AuthURL != "" {
					st.AuthURL = raw.AuthURL
				}
				if raw.BackendState == "Running" {
					st.AuthURL = ""
				}
				st.HTTPSEnabled = len(raw.CertDomains) > 0
				if raw.Self != nil {
					fqdn := strings.TrimSuffix(raw.Self.DNSName, ".")
					st.FQDN = fqdn
					if fqdn != "" {
						st.HostnameActual = strings.SplitN(fqdn, ".", 2)[0]
						st.HasSuffix = st.HostnameActual != *hostname
						st.PublicURL = "https://" + fqdn + "/mcp"
						st.PrivateURL = "https://" + fqdn + ":8443/"
					}
					st.FunnelEnabled = raw.Self.HasCap(tailcfg.NodeAttrFunnel)
					if raw.Self.KeyExpiry != nil && !raw.Self.KeyExpiry.IsZero() {
						st.KeyExpiry = raw.Self.KeyExpiry.UTC().Format(time.RFC3339)
					}
					st.DerpRegion = raw.Self.Relay
					directPeer := raw.Self.CurAddr != ""
					if !directPeer {
						for _, peer := range raw.Peer {
							if peer != nil && peer.CurAddr != "" {
								directPeer = true
								break
							}
						}
					}
					if directPeer {
						st.RouteKind = "direct"
					} else if raw.Self.Relay != "" {
						st.RouteKind = "relay"
					} else {
						st.RouteKind = "unknown"
					}
				}
				ready := raw.BackendState == "Running"
				if raw.BackendState == "NeedsLogin" && st.AuthURL == "" && time.Since(lastLoginKick) > 6*time.Second {
					needKick = true
					lastLoginKick = time.Now()
				}
				mu.Unlock()
				if needKick {
					kctx, kcancel := context.WithTimeout(ctx, 4*time.Second)
					_ = lc.StartLoginInteractive(kctx)
					kcancel()
				}
				if ready {
					startListeners()
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()

	sig := make(chan os.Signal, 2)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	select {
	case <-ctx.Done():
	case <-sig:
	}

	if funnelSrv != nil {
		_ = funnelSrv.Close()
	}
	if privateSrv != nil {
		_ = privateSrv.Close()
	}
	_ = ts.Close()
	_ = ctlSrv.Close()
}
