package main

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/allowlist"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/routeproxy"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

func TestRunRejectsBadRouteProxyMaxAge(t *testing.T) {
	for _, v := range []string{"5s", "48h", "soon"} {
		err := cmdRun([]string{"--state", filepath.Join(t.TempDir(), "missing.json"), "--route-proxy-max-age", v})
		if err == nil || !strings.Contains(err.Error(), "--route-proxy-max-age") {
			t.Errorf("%s: err = %v", v, err)
		}
	}
}

func TestStartRouteProxyRefusesNonLoopback(t *testing.T) {
	reg := status.New(status.Config{})
	store := allowlist.NewStore(filepath.Join(t.TempDir(), "routes.json"))
	for _, addr := range []string{"0.0.0.0:0", "192.0.2.10:7395", "example.com:7395"} {
		if stop, err := startRouteProxy(context.Background(), addr, routeproxy.DefaultMaxAge, store, reg); err == nil {
			stop()
			t.Errorf("%s accepted", addr)
		}
	}
	if reg.Snapshot().RouteProxy.Enabled {
		t.Fatal("a refused listener marked the proxy enabled")
	}
}

func TestStartRouteProxyReportsAndRefusesWithoutList(t *testing.T) {
	reg := status.New(status.Config{})
	store := allowlist.NewStore(filepath.Join(t.TempDir(), "routes.json"))
	if err := store.Load(); err != nil {
		t.Fatal(err)
	}
	stop, err := startRouteProxy(context.Background(), "127.0.0.1:0", routeproxy.DefaultMaxAge, store, reg)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	snap := reg.Snapshot()
	p := snap.RouteProxy
	if !p.Enabled || p.Allowing || p.RefusingReason != routeproxy.ReasonNoList || p.MaxAgeSeconds != 600 {
		t.Fatalf("route proxy = %+v", p)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !reg.Snapshot().RouteProxy.Enforcing {
		if time.Now().After(deadline) {
			t.Fatal("never enforcing")
		}
		time.Sleep(10 * time.Millisecond)
	}
	req, _ := http.NewRequest(http.MethodGet, "http://"+p.Listen+"/", nil)
	req.Host = "10.0.4.12:8080"
	res, err := (&http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d", res.StatusCode)
	}
	if got := reg.Snapshot().RouteProxy.Requests.RefusedByReason[routeproxy.ReasonNoList]; got != 1 {
		t.Fatalf("refused_by_reason = %v", reg.Snapshot().RouteProxy.Requests.RefusedByReason)
	}
}
