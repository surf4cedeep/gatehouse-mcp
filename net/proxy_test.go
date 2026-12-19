package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPublicAllowlist(t *testing.T) {
	allowed := []string{
		"/mcp",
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
		"/.well-known/oauth-protected-resource/mcp",
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-authorization-server/mcp",
		"/oauth/register",
		"/oauth/authorize",
		"/oauth/authorize/status",
		"/oauth/token",
		"/oauth/revoke",
	}
	for _, p := range allowed {
		if !IsPublicAllowed(p) {
			t.Errorf("expected public allowlist to allow %q", p)
		}
	}

	denied := []string{
		"/",
		"/health",
		"/api/state",
		"/api/panel/identities/create",
		"/static/app.js",
		"/mcp/../api/state",
		"/oauth/../health",
		"/mcp/extra",
		"/\\mcp",
	}
	for _, p := range denied {
		if IsPublicAllowed(p) {
			t.Errorf("expected public allowlist to DENY %q", p)
		}
	}
}

func TestReverseProxyOriginRewriteAndIsolation(t *testing.T) {
	var seenPort, seenXFF, seenPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenPort = r.Header.Get("X-Gatehouse-Port")
		seenXFF = r.Header.Get("X-Forwarded-For")
		seenPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	u, _ := url.Parse(upstream.URL)
	pub := NewReverseProxy(u, "public")
	priv := NewReverseProxy(u, "private")

	// Public port blocks app UI / API with 404
	for _, p := range []string{"/", "/api/state", "/health"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", p, nil)
		pub.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("public %s expected 404, got %d", p, rec.Code)
		}
	}

	// Public port allows /mcp and strips forged headers
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/mcp", nil)
	req.Header.Set("X-Gatehouse-Port", "private")
	req.Header.Set("X-Forwarded-For", "127.0.0.1")
	pub.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("public /mcp expected 200, got %d", rec.Code)
	}
	if seenPort != "public" {
		t.Errorf("forged X-Gatehouse-Port not rewritten: got %q", seenPort)
	}
	if seenXFF != "" {
		t.Errorf("forged X-Forwarded-For not stripped: got %q", seenXFF)
	}
	if seenPath != "/mcp" {
		t.Errorf("unexpected path: %q", seenPath)
	}

	// Private port allows app UI and stamps private
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest("GET", "/", nil)
	req2.Header.Set("X-Gatehouse-Port", "public")
	priv.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || seenPort != "private" {
		t.Errorf("private / expected 200+private, got %d / %q", rec2.Code, seenPort)
	}
}

func TestReverseProxyRestartFallback503(t *testing.T) {
	// Point to an unused local port with short test retry window to verify GH-SRV-503 JSON error
	u, _ := url.Parse("http://127.0.0.1:1")
	pub := NewDynamicReverseProxy(NewUpstreamHolder(u), "public", 2, 50*time.Millisecond)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil)
	pub.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when upstream down, got %d", rec.Code)
	}
	if body := rec.Body.String(); !strings.Contains(body, "GH-SRV-503") || rec.Header().Get("Retry-After") == "" {
		t.Errorf("expected GH-SRV-503 JSON + Retry-After, got %q", body)
	}
}

// The core receives the POST (tool executed) and the connection
// dies before the answer. The proxy must NOT repeat it: exactly one execution and a
// guided GH-SRV-502 for the AI, never a silent second run.
func TestReverseProxyNeverRepeatsPostAfterAmbiguousFailure(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		hits.Add(1)
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Fatal("no hijacker")
		}
		c, _, _ := hj.Hijack()
		_ = c.Close() // executed, then the answer is lost
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	pub := NewDynamicReverseProxy(NewUpstreamHolder(u), "public", 10, 10*time.Millisecond)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_file","arguments":{"path":"a.txt"}}}`))
	pub.ServeHTTP(rec, req)
	if n := hits.Load(); n != 1 {
		t.Fatalf("POST executed %d times after an ambiguous failure; want exactly 1", n)
	}
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "GH-SRV-502") ||
		!strings.Contains(rec.Body.String(), "next_step") {
		t.Fatalf("want guided GH-SRV-502, got %d %q", rec.Code, rec.Body.String())
	}

	// An idempotent GET may still be retried (it cannot execute anything twice).
	hits.Store(0)
	rec2 := httptest.NewRecorder()
	pub.ServeHTTP(rec2, httptest.NewRequest("GET", "/.well-known/oauth-authorization-server", nil))
	if hits.Load() < 2 {
		t.Fatalf("idempotent GET should be retried, got %d attempts", hits.Load())
	}
}

func TestReverseProxyHotSwapDuringPost(t *testing.T) {
	// Start pointing at dead port, then hot-swap UpstreamHolder to live upstream while POST is in flight
	dead, _ := url.Parse("http://127.0.0.1:1")
	holder := NewUpstreamHolder(dead)
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer live.Close()
	liveU, _ := url.Parse(live.URL)
	go func() {
		time.Sleep(150 * time.Millisecond)
		holder.Set(liveU)
	}()
	pub := NewDynamicReverseProxy(holder, "public", 15, 60*time.Millisecond)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	pub.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("expected 200 after hot-swap retry, got %d %q", rec.Code, rec.Body.String())
	}
}

// An owner who takes longer than the header limit used to become a 502.
// The core now starts the answer early; a core that says nothing is still cut.
func TestWaitingForTheOwnerOutlivesTheHeaderLimit(t *testing.T) {
	old := coreHeaderTimeout
	coreHeaderTimeout = 150 * time.Millisecond
	defer func() { coreHeaderTimeout = old }()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		if r.Header.Get("X-Silent") == "" {
			w.Header().Set("Content-Type", "text/event-stream")
			for i := 0; i < 4; i++ {
				_, _ = w.Write([]byte(": aguardando\n\n"))
				w.(http.Flusher).Flush()
				time.Sleep(100 * time.Millisecond)
			}
		} else {
			time.Sleep(400 * time.Millisecond)
		}
		_, _ = w.Write([]byte("data: pronto\n\n"))
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	pub := httptest.NewServer(NewDynamicReverseProxy(NewUpstreamHolder(u), "public", 2, 10*time.Millisecond))
	defer pub.Close()
	ask := func(silent string) (int, string, time.Duration) {
		req, _ := http.NewRequest("POST", pub.URL+"/mcp", strings.NewReader("{}"))
		req.Header.Set("X-Silent", silent)
		t0 := time.Now()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		first := time.Since(t0)
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), first
	}
	code, body, first := ask("")
	if code != http.StatusOK || !strings.HasSuffix(body, "data: pronto\n\n") || strings.Count(body, "aguardando") != 4 {
		t.Fatalf("waiting call was cut: %d %q", code, body)
	}
	if first > 300*time.Millisecond {
		t.Fatalf("signs of life were held back by the proxy: first byte after %v", first)
	}
	if code, body, _ = ask("1"); code != http.StatusBadGateway || !strings.Contains(body, "GH-SRV-502") {
		t.Fatalf("a silent core must still be cut with a cause, got %d %q", code, body)
	}
}

// A connection that opens and never finishes its headers is closed; an answer that takes
// longer than both limits (an owner deciding) is not.
func TestSilentConnectionsAreClosedAndSlowAnswersAreNot(t *testing.T) {
	oldH, oldI := headerTimeout, idleTimeout
	headerTimeout, idleTimeout = 150*time.Millisecond, 150*time.Millisecond
	defer func() { headerTimeout, idleTimeout = oldH, oldI }()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(500 * time.Millisecond)
		_, _ = w.Write([]byte("ok"))
	}))
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("POST /mcp HTTP/1.1\r\nHost: x\r\nX-Devagar: "))
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	start := time.Now()
	for {
		if _, err := c.Read(make([]byte, 512)); err != nil {
			break
		}
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("silent connection still open after %v", took)
	}
	resp, err := http.Get("http://" + ln.Addr().String() + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("slow answer was cut: %v", err)
	}
	_ = resp.Body.Close()
}

func TestPublicDoorHasALimitAndSaysSo(t *testing.T) {
	free := make(chan struct{})
	inside := make(chan struct{}, 2)
	h := limitAtOnce(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		inside <- struct{}{}
		<-free
	}), 2)
	done := make(chan struct{}, 2)
	for i := 0; i < 2; i++ {
		go func() {
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/mcp", nil))
			done <- struct{}{}
		}()
		<-inside
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", nil))
	if rec.Code != 503 || rec.Header().Get("Retry-After") == "" || !strings.Contains(rec.Body.String(), "next_step") {
		t.Fatalf("third request: %d %s", rec.Code, rec.Body.String())
	}
	close(free)
	<-done
	<-done
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp", nil))
	if rec.Code != 200 {
		t.Fatalf("a freed place is usable again, got %d", rec.Code)
	}
}

func TestPrivateDoorSaysWhetherItIsHTTPS(t *testing.T) {
	var proto string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto = r.Header.Get("X-Forwarded-Proto")
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	h := NewReverseProxy(u, "private")
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://node/api/state", nil))
	if proto != "http" {
		t.Errorf("plain private request announced as %q", proto)
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "https://node/api/state", nil))
	if proto != "https" {
		t.Errorf("TLS private request announced as %q", proto)
	}
}
