package api

import (
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/morche/backend/internal/database/sqlc"
	"github.com/morche/backend/internal/sshprobe"
)

func TestServerLinksBackoff(t *testing.T) {
	var l serverLinks
	s := sqlc.Server{ID: uuid.New(), Host: "10.0.0.1", Port: 22, Username: "root", HostKey: "k"}
	every := 15 * time.Second
	now := time.Now()

	gaps := []time.Duration{}
	for range 5 {
		l.after(s, sshprobe.StatusUnreachable, every)
		gaps = append(gaps, l.get(s.ID, connVersion(s)).next.Sub(now).Round(time.Second))
	}
	want := []time.Duration{15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 2 * time.Minute}
	for i := range want {
		if gaps[i] != want[i] {
			t.Fatalf("gap %d = %v, want %v (all %v)", i, gaps[i], want[i], gaps)
		}
	}
	if !l.waiting(s, now) {
		t.Fatal("should wait after failures")
	}

	l.after(s, sshprobe.StatusOnline, every)
	if l.waiting(s, now) {
		t.Fatal("online clears the wait")
	}

	l.after(s, sshprobe.StatusAuthFailed, every)
	if !l.waiting(s, now.Add(29*time.Minute)) {
		t.Fatal("a refused login waits 30 minutes")
	}
	// New credentials start over.
	s.PasswordEnc = []byte("new")
	if l.waiting(s, now) {
		t.Fatal("changed settings should not wait")
	}
}
