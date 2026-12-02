package api

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestFleetCacheDedupesAndKeepsFresh(t *testing.T) {
	c := &fleetCache{entries: map[string]fleetEntry{}, inflight: map[string]chan struct{}{}, sem: make(chan struct{}, 8)}
	var reads atomic.Int32
	release := make(chan struct{})
	read := func(context.Context, string) (DockerFleetServer, []DockerContainer) {
		reads.Add(1)
		<-release
		return DockerFleetServer{State: dockerReady, Running: 3}, []DockerContainer{{}}
	}

	a := c.refresh("s1", read)
	b := c.refresh("s1", read)
	if a != b {
		t.Fatal("a second refresh during a read should share it")
	}
	if _, ok := c.get("s1"); ok {
		t.Fatal("no entry before the first answer")
	}
	select {
	case <-a:
		t.Fatal("closed before the read ended")
	case <-time.After(20 * time.Millisecond):
	}
	close(release)
	<-a
	e, ok := c.get("s1")
	if !ok || e.server.Running != 3 || len(e.containers) != 1 {
		t.Fatalf("entry = %+v, %v", e, ok)
	}
	select {
	case <-c.refresh("s1", read):
	default:
		t.Fatal("a fresh entry should answer at once")
	}
	if n := reads.Load(); n != 1 {
		t.Fatalf("reads = %d, want 1", n)
	}
}

func TestFleetCacheServesStaleWhileReading(t *testing.T) {
	c := &fleetCache{entries: map[string]fleetEntry{}, inflight: map[string]chan struct{}{}, sem: make(chan struct{}, 8)}
	c.entries["s1"] = fleetEntry{at: time.Now().Add(-time.Minute), server: DockerFleetServer{State: dockerReady, Running: 1}}
	release := make(chan struct{})
	w := c.refresh("s1", func(context.Context, string) (DockerFleetServer, []DockerContainer) {
		<-release
		return DockerFleetServer{State: dockerReady, Running: 2}, nil
	})
	if e, _ := c.get("s1"); e.server.Running != 1 {
		t.Fatal("the old answer should stay while the new one is read")
	}
	close(release)
	<-w
	if e, _ := c.get("s1"); e.server.Running != 2 {
		t.Fatal("the new answer should replace it")
	}
}
