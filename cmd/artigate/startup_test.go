//go:build unix

package main

import (
	"bytes"
	"context"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the actual command in an isolated test process. Startup can call
// log.Fatal, and the shutdown signal must reach only this server.
func lowCLICommand(t *testing.T, root string, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	flags := []string{"-test.run=^TestLowCLIStartup$", "--", "--listen", "127.0.0.1:0", "--root", root, "--export-dir", filepath.Join(root, "export")}
	cmd := exec.CommandContext(ctx, os.Args[0], append(flags, args...)...)
	// Preserve Go's coverage directory without inheriting transport or auth settings.
	cmd.Env = []string{"ARTIGATE_TEST_LOW_CHILD=1", "GOCOVERDIR=" + os.Getenv("GOCOVERDIR")}
	return cmd
}

func TestLowCLIStartup(t *testing.T) {
	if os.Getenv("ARTIGATE_TEST_LOW_CHILD") == "1" {
		os.Args = append([]string{"artigate", "low"}, flag.Args()...)
		main()
		os.Exit(0)
	}

	root := t.TempDir()
	pub, priv := newTestKeys(t)
	key := filepath.Join(root, "low.ed25519")
	if err := writeKeyFile(key, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	// With low-state.json missing, the persisted ledger must still prevent
	// a restart from announcing a lower sequence to the receiver.
	writeFile(t, filepath.Join(root, "recovery-ledger.json"), []byte(`{"format":1,"next_sequences":{"go":43},"pruned_through":{}}`))

	// Use the first heartbeat as a readiness signal. This avoids reserving
	// a fixed port or guessing how long SQLite and the server take to start.
	token := strings.Repeat("x", minDiodeTokenBytes)
	received := make(chan []byte, 1)
	diode := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/diode/"+diodeHeartbeatFileName || !diodeTokenOK(r, token) {
			t.Errorf("unexpected heartbeat request %s %s or missing bearer token", r.Method, r.URL.Path)
		}
		pkt, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		received <- pkt
	}))
	defer diode.Close()

	cmd := lowCLICommand(t, root, "--private-key", key)
	cmd.Env = append(cmd.Env,
		"ARTIGATE_DIODE_URL="+diode.URL+"/diode",
		"ARTIGATE_DIODE_TOKEN="+token,
		"ARTIGATE_DIODE_HEARTBEAT=1h",
		"ARTIGATE_LOW_AUTH=alice:"+decoyArgon2Hash,
	)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		t.Fatalf("low side exited before its first heartbeat: %v\n%s", err, logs.String())
	case packet := <-received:
		hb, err := parseDiodeHeartbeatPacket(pub, packet)
		if err != nil || hb.Streams[streamGo] != 42 || hb.Generator != versionString() {
			t.Errorf("startup heartbeat = %+v, %v", hb, err)
		}
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Errorf("interrupt low side: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("low side failed to shut down cleanly: %v\n%s", err, logs.String())
	}
	if info, err := os.Stat(filepath.Join(root, "session.key")); err != nil || info.Size() != sessionHashKeyLen+sessionBlockKeyLen || info.Mode().Perm() != 0o600 {
		t.Fatalf("low side did not initialize a private session key: %v, %v", info, err)
	}
}

func TestLowCLIRequiresSigningKey(t *testing.T) {
	root := t.TempDir()
	out, err := lowCLICommand(t, root).CombinedOutput()
	if err == nil || !bytes.Contains(out, []byte("--private-key is required")) {
		t.Fatalf("missing signing key: %v\n%s", err, out)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
		t.Fatalf("invalid startup touched storage: %v, %v", entries, err)
	}
}
