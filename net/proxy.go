package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync/atomic"
	"time"
)

// UpstreamHolder stores the current upstream URL atomically so /set-upstream
// can hot-swap the local Gatehouse core with zero Funnel downtime.
type UpstreamHolder struct {
	cur atomic.Pointer[url.URL]
}

func NewUpstreamHolder(u *url.URL) *UpstreamHolder {
	h := &UpstreamHolder{}
	h.cur.Store(u)
	return h
}

func (h *UpstreamHolder) Get() *url.URL  { return h.cur.Load() }
func (h *UpstreamHolder) Set(u *url.URL) { h.cur.Store(u) }

// IsPublicAllowed enforces the strict public-port allowlist:
// ONLY /mcp, /.well-known/oauth-*, and public /oauth/* endpoints are exposed
// on the Funnel :443 listener. Everything else (the app UI, /api/*, /health)
// returns 404 by construction.
func IsPublicAllowed(rawPath string) bool {
	if rawPath == "" || strings.Contains(rawPath, "..") || strings.Contains(rawPath, "\\") {
		return false
	}
	clean := path.Clean(rawPath)
	if clean != rawPath && rawPath != clean+"/" {
		return false
	}
	switch clean {
	case "/mcp",
		"/favicon.ico",
		"/favicon.png",
		"/favicon-32.png",
		"/favicon-192.png",
		"/icon.svg",
		"/icon-256.png",
		"/icon-512.png",
		"/apple-touch-icon.png",
		"/apple-touch-icon-precomposed.png",
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-authorization-server",
		"/oauth/register",
		"/oauth/authorize",
		"/oauth/authorize/status",
		"/oauth/token",
		"/oauth/revoke":
		return true
	}
	if strings.HasPrefix(clean, "/.well-known/oauth-protected-resource/") ||
		strings.HasPrefix(clean, "/.well-known/oauth-authorization-server/") {
		return true
	}
	return false
}

// errAmbiguous marks a failure AFTER a connection to the core was obtained: the
// request may have been written and executed, so it is never repeated (no
// duplicate tool execution behind the user's back).
type errAmbiguous struct{ cause error }

func (e *errAmbiguous) Error() string { return "ambiguous upstream failure: " + e.cause.Error() }
func (e *errAmbiguous) Unwrap() error { return e.cause }

func idempotentMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// retryingTransport bridges core restarts (e.g. Reiniciar) by retrying failures for
// up to 20s (or maxAttempts when overridden in tests) before returning GH-SRV-503.
// A non-idempotent request (POST /mcp, /oauth/token, …) is retried ONLY while no
// connection was ever obtained (dial refused: nothing reached the core). Once a
// connection existed, a failure is ambiguous and is surfaced as GH-SRV-502 instead.
type retryingTransport struct {
	base        http.RoundTripper
	holder      *UpstreamHolder
	maxAttempts int
	backoff     time.Duration
}

func (rt *retryingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	maxTry := rt.maxAttempts
	if maxTry <= 0 {
		maxTry = 80 // 80 * 250ms = 20s hold during zero-downtime swap
	}
	step := rt.backoff
	if step <= 0 {
		step = 250 * time.Millisecond
	}
	// Buffer small bodies (<= 2 MB) so POST /mcp calls fired during Reiniciar can be retried cleanly
	var savedBody []byte
	if req.Body != nil && req.ContentLength <= (2<<20) {
		if b, err := io.ReadAll(io.LimitReader(req.Body, (2<<20)+1)); err == nil && len(b) <= (2<<20) {
			_ = req.Body.Close()
			savedBody = b
			req.ContentLength = int64(len(savedBody))
			req.Body = io.NopCloser(bytes.NewReader(savedBody))
		}
	}
	var gotConn atomic.Bool
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { gotConn.Store(true) }}
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
	var resp *http.Response
	var err error
	for i := 0; i < maxTry; i++ {
		if req.Context().Err() != nil {
			return nil, req.Context().Err()
		}
		if rt.holder != nil {
			if u := rt.holder.Get(); u != nil {
				req.URL.Scheme = u.Scheme
				req.URL.Host = u.Host
			}
		}
		if savedBody != nil && i > 0 {
			req.Body = io.NopCloser(bytes.NewReader(savedBody))
			req.ContentLength = int64(len(savedBody))
		}
		gotConn.Store(false)
		resp, err = rt.base.RoundTrip(req)
		if err == nil {
			return resp, nil
		}
		if gotConn.Load() && !idempotentMethod(req.Method) {
			return nil, &errAmbiguous{cause: err}
		}
		if i < maxTry-1 {
			select {
			case <-req.Context().Done():
				return nil, req.Context().Err()
			case <-time.After(step):
			}
		}
	}
	return nil, err
}

// maxPublicAtOnce caps what the internet can keep open at the same time, below what the
// core serves in total (MAX_CONNECTIONS in gatehouse/mcp_server.py): a crowd at the public
// door never locks the owner out of the panel.
const maxPublicAtOnce = 96

// headerTimeout and idleTimeout close connections that open and say nothing. There is no
// write timeout: an answer may wait minutes for the owner, and SSE streams stay open.
var headerTimeout, idleTimeout = 10 * time.Second, 2 * time.Minute

func newServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, ReadHeaderTimeout: headerTimeout, IdleTimeout: idleTimeout, MaxHeaderBytes: 64 << 10}
}

func limitAtOnce(h http.Handler, n int) http.Handler {
	slots := make(chan struct{}, n)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			h.ServeHTTP(w, r)
		default:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Retry-After", "5")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"too_many_connections","code":"GH-SRV-504","message":"O Gatehouse já atende o máximo de pedidos ao mesmo tempo (GH-SRV-504).","next_step":"Espere alguns segundos e tente de novo."}`))
		}
	})
}

// coreHeaderTimeout is how long the core may stay without starting an answer. The core
// opens the answer of a slow call before this (gatehouse/call_link.py), so reaching it
// means a core that is stuck, not an owner who is still deciding.
var coreHeaderTimeout = 30 * time.Second

// NewReverseProxy creates an origin-rewriting reverse proxy with static upstream.
func NewReverseProxy(upstream *url.URL, portLabel string) http.Handler {
	return NewDynamicReverseProxy(NewUpstreamHolder(upstream), portLabel, 80, 250*time.Millisecond)
}

// NewDynamicReverseProxy creates an origin-rewriting reverse proxy backed by an
// atomically swappable UpstreamHolder, FlushInterval=-1 for SSE streaming, and
// transparent retry up to maxAttempts*backoff during core restarts.
func NewDynamicReverseProxy(holder *UpstreamHolder, portLabel string, maxAttempts int, backoff time.Duration) http.Handler {
	baseTr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ResponseHeaderTimeout: coreHeaderTimeout,
		DisableKeepAlives:     false,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
	}
	rp := &httputil.ReverseProxy{
		FlushInterval: -1, // immediate flush for MCP Streamable HTTP SSE (text/event-stream)
		Transport:     &retryingTransport{base: baseTr, holder: holder, maxAttempts: maxAttempts, backoff: backoff},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			var amb *errAmbiguous
			if errors.As(err, &amb) {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(`{"error":"upstream_ambiguous","code":"GH-SRV-502","message":"A conexão com o Gatehouse caiu depois que o pedido foi enviado, e ele não foi repetido para não executar duas vezes (GH-SRV-502).","next_step":"Confira se a ação aconteceu (por exemplo, releia o arquivo) antes de pedir de novo."}`))
				return
			}
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"core_restarting","code":"GH-SRV-503","message":"Gatehouse está reiniciando. Tente novamente em alguns segundos (GH-SRV-503)."}`))
		},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.Header.Del("X-Gatehouse-Port")
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Real-IP")
			pr.Out.Header.Del("Forwarded")
			pr.SetURL(holder.Get())
			pr.Out.Header.Set("X-Gatehouse-Port", portLabel)
			if pr.In.Host != "" {
				pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			}
			// The private door falls back to plain HTTP when the node has no certificate.
			proto := "https"
			if portLabel == "private" && pr.In.TLS == nil {
				proto = "http"
			}
			pr.Out.Header.Set("X-Forwarded-Proto", proto)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if portLabel == "public" && !IsPublicAllowed(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		rp.ServeHTTP(w, r)
	})
}
