package main

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func retentionTestFixture(t *testing.T) (retentionOptions, ed25519.PrivateKey) {
	t.Helper()
	pub, priv := newTestKeys(t)
	root := checkpointTestRoot(t, map[string]int64{streamGo: 1})
	store, err := OpenExportedStore(filepath.Join(root, "exported.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(root, "bundles")
	writeSignedBundle(t, archive, priv, 1, 0, []moduleSpec{{"example.com/retention", "v1.0.0"}})
	cp := filepath.Join(t.TempDir(), "checkpoint")
	if _, err := createRecoveryCheckpoint(t.Context(), checkpointOptions{Root: root, Output: cp, PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	writeSignedBundle(t, archive, priv, 2, 1, []moduleSpec{{"example.com/retention", "v1.1.0"}})
	checkpointTestState(t, root, map[string]int64{streamGo: 2})
	return retentionOptions{Root: root, ExportDir: t.TempDir(), Checkpoints: []string{cp}, PublicKey: pub, AllowBootstrap: true}, priv
}

func TestRecoveryRetentionPlansPreserveRecoveryPaths(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		change func(*testing.T, *retentionOptions, ed25519.PrivateKey)
		want   int64
	}{
		{name: "checkpoint bootstrap", want: 1},
		{name: "unknown receivers", change: func(_ *testing.T, o *retentionOptions, _ ed25519.PrivateKey) { o.AllowBootstrap = false }, want: 0},
		{name: "receiver at zero", change: func(_ *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			o.ReceiverFloors = map[string]int64{streamGo: 0}
		}, want: 0},
		{name: "confirmed receiver", change: func(_ *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			o.AllowBootstrap = false
			o.ReceiverFloors = map[string]int64{streamGo: 1}
		}, want: 1},
		{name: "oldest retained checkpoint", change: func(t *testing.T, o *retentionOptions, priv ed25519.PrivateKey) {
			cp := filepath.Join(t.TempDir(), "newer")
			if _, err := createRecoveryCheckpoint(t.Context(), checkpointOptions{Root: o.Root, Output: cp, PrivateKey: priv}); err != nil {
				t.Fatal(err)
			}
			o.Checkpoints = append(o.Checkpoints, cp)
		}, want: 1},
		{name: "pending outbound bundle", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			for _, suffix := range bundleSuffixes() {
				name := bundleIDFor(streamGo, 1) + suffix
				if err := copyFileAtomic(filepath.Join(o.Root, "bundles", name), filepath.Join(o.ExportDir, name), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}, want: 0},
		{name: "default heartbeat", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			writeFile(t, filepath.Join(o.ExportDir, diodeHeartbeatFileName), []byte("pinned heartbeat"))
		}, want: 1},
		{name: "pending metadata", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			store, err := OpenExportedStore(filepath.Join(o.Root, "exported.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = store.Close() }()
			if err := store.MarkPendingMetadata(streamGo, []ManifestFile{{Path: "pending", SHA256: strings.Repeat("a", 64), Size: 1}}); err != nil {
				t.Fatal(err)
			}
		}, want: 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts, priv := retentionTestFixture(t)
			if tc.change != nil {
				tc.change(t, &opts, priv)
			}
			plan, err := planRecoveryRetention(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if plan.Cutoffs[streamGo] != tc.want {
				t.Fatalf("cutoff = %d, want %d", plan.Cutoffs[streamGo], tc.want)
			}
			if len(plan.Candidates) != int(tc.want)*3 {
				t.Fatalf("candidates = %d, want %d", len(plan.Candidates), tc.want*3)
			}
			if !validRetentionPlanID(plan) {
				t.Fatal("plan has invalid content ID")
			}
		})
	}
}

func TestRecoveryRetentionRejectsUnsafePlans(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		change func(*testing.T, *retentionOptions, ed25519.PrivateKey)
	}{
		{name: "duplicate checkpoint", change: func(_ *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			o.Checkpoints = append(o.Checkpoints, o.Checkpoints[0])
		}},
		{name: "negative receiver floor", change: func(_ *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			o.ReceiverFloors = map[string]int64{streamGo: -1}
		}},
		{name: "spool overlaps archive", change: func(_ *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			o.ExportDir = filepath.Join(o.Root, "bundles")
		}},
		{name: "spool has a directory", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			mustMkdir(t, filepath.Join(o.ExportDir, "new"))
		}},
		{name: "unfinished spool write", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			writeFile(t, filepath.Join(o.ExportDir, "incoming.tmp"), nil)
		}},
		{name: "unfinished archive write", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			writeFile(t, filepath.Join(o.Root, "bundles", "incoming.tmp"), nil)
		}},
		{name: "missing pending metadata database", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			if err := os.Remove(filepath.Join(o.Root, "exported.db")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "unreadable pending metadata", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			writeFile(t, filepath.Join(o.Root, "exported.db"), []byte("damaged database"))
		}},
		{name: "invalid signature before checkpoint", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			o.ReceiverFloors = map[string]int64{streamGo: 0}
			writeFile(t, filepath.Join(o.Root, "bundles", bundleIDFor(streamGo, 1)+".manifest.json.sig"), []byte("invalid"))
		}},
		{name: "receiver needs missing pre-checkpoint bundle", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			o.ReceiverFloors = map[string]int64{streamGo: 0}
			for _, suffix := range bundleSuffixes() {
				if err := os.Remove(filepath.Join(o.Root, "bundles", bundleIDFor(streamGo, 1)+suffix)); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{name: "missing checkpoint", change: func(_ *testing.T, o *retentionOptions, _ ed25519.PrivateKey) { o.Checkpoints = nil }},
		{name: "missing replay bundle", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			for _, suffix := range bundleSuffixes() {
				if err := os.Remove(filepath.Join(o.Root, "bundles", bundleIDFor(streamGo, 2)+suffix)); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{name: "partial archive", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			if err := os.Remove(filepath.Join(o.Root, "bundles", bundleIDFor(streamGo, 2)+".tar.gz")); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "corrupt retained receiver tail", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			o.ReceiverFloors = map[string]int64{streamGo: 0}
			writeFile(t, filepath.Join(o.Root, "bundles", bundleIDFor(streamGo, 1)+".tar.gz"), []byte("broken old archive"))
		}},
		{name: "wrong key", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			pub, _ := newTestKeys(t)
			o.PublicKey = pub
		}},
		{name: "future receiver", change: func(_ *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			o.ReceiverFloors = map[string]int64{streamGo: 3}
		}},
		{name: "checkpoint inside archive", change: func(t *testing.T, o *retentionOptions, _ ed25519.PrivateKey) {
			inside := filepath.Join(o.Root, "bundles", "checkpoint")
			if err := os.Mkdir(inside, 0o700); err != nil {
				t.Fatal(err)
			}
			o.Checkpoints = []string{inside}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			opts, priv := retentionTestFixture(t)
			tc.change(t, &opts, priv)
			if _, err := planRecoveryRetention(t.Context(), opts); err == nil {
				t.Fatal("unsafe retention plan succeeded")
			}
		})
	}
}

func TestRecoveryRetentionApplyRejectsChangedInputs(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"plan", "archive", "state", "checkpoint", "spool", "different spool", "different checkpoint", "missing root", "invalid key"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			opts, _ := retentionTestFixture(t)
			plan, err := planRecoveryRetention(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "different spool":
				opts.ExportDir = t.TempDir()
			case "different checkpoint":
				opts.Checkpoints = []string{t.TempDir()}
			case "missing root":
				opts.Root = filepath.Join(t.TempDir(), "missing")
			case "invalid key":
				opts.PublicKey = nil
			case "plan":
				plan.Cutoffs[streamGo] = 2
			case "archive":
				writeFile(t, plan.Candidates[0].Path, []byte("modified archive manifest"))
			case "state":
				checkpointTestState(t, opts.Root, map[string]int64{streamGo: 3})
			case "checkpoint":
				writeFile(t, filepath.Join(opts.Checkpoints[0], "manifest.json"), []byte("modified checkpoint"))
			case "spool":
				writeFile(t, filepath.Join(opts.ExportDir, diodeHeartbeatFileName), []byte("new heartbeat"))
			}
			if err := applyRecoveryRetention(t.Context(), opts, plan); err == nil {
				t.Fatal("changed inputs accepted")
			}
			if !bundleCompleteInDir(filepath.Join(plan.Root, "bundles"), bundleIDFor(streamGo, 1)) {
				t.Fatal("rejected apply deleted archive")
			}
		})
	}
}

func TestRecoveryRetentionApplyPersistsSequenceFloor(t *testing.T) {
	t.Parallel()
	opts, _ := retentionTestFixture(t)
	plan, err := planRecoveryRetention(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	var saved recoveryRetentionPlan
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	rebound, err := recoveryRetentionOptions(saved, opts.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyRecoveryRetention(t.Context(), rebound, saved); err != nil {
		t.Fatal(err)
	}
	if bundleCompleteInDir(filepath.Join(opts.Root, "bundles"), bundleIDFor(streamGo, 1)) {
		t.Fatal("old bundle not pruned")
	}
	if !bundleCompleteInDir(filepath.Join(opts.Root, "bundles"), bundleIDFor(streamGo, 2)) {
		t.Fatal("required tail pruned")
	}
	if err := applyRecoveryRetention(t.Context(), rebound, saved); err != nil {
		t.Fatalf("idempotent apply: %v", err)
	}
	checkpointTestState(t, opts.Root, map[string]int64{streamGo: 0})
	low := &LowServer{cfg: LowConfig{Root: opts.Root, ExportDir: opts.ExportDir}, statePath: filepath.Join(opts.Root, "low-state.json"), state: LowState{Sequences: map[string]int64{}}}
	if err := low.loadState(); err != nil {
		t.Fatal(err)
	}
	if seq, err := low.allocateSequence(streamGo); err != nil || seq != 3 {
		t.Fatalf("next sequence after stale state restore = %d, %v; want 3", seq, err)
	}
	if err := os.Remove(filepath.Join(opts.Root, "recovery-ledger.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := low.allocateSequence(streamGo); err == nil {
		t.Fatal("missing ledger permitted allocation after prune")
	}
}

func TestRecoveryRetentionResumesInterruptedDeletion(t *testing.T) {
	t.Parallel()
	for _, crash := range []string{"before journal rename", "before ledger", "after first unlink"} {
		t.Run(crash, func(t *testing.T) {
			t.Parallel()
			opts, _ := retentionTestFixture(t)
			plan, err := planRecoveryRetention(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			journal := recoveryRetentionJournal{Format: 1, Plan: plan}
			dir := recoveryRetentionJournalDir(opts.Root)
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			journalPath := filepath.Join(dir, "plan-"+plan.ID+".json")
			if crash == "before journal rename" {
				journalPath += ".tmp"
			}
			if err := writeJSONAtomic(journalPath, journal, 0o600); err != nil {
				t.Fatal(err)
			}
			if crash == "after first unlink" {
				if err := persistRetentionLedger(opts.Root, plan); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(plan.Candidates[0].Path); err != nil {
					t.Fatal(err)
				}
			}
			if err := checkRecoveryRetentionIdle(opts.Root); (err != nil) != (crash != "before journal rename") {
				t.Fatalf("unfinished prune startup check = %v for %s", err, crash)
			}
			if err := applyRecoveryRetention(t.Context(), opts, plan); err != nil {
				t.Fatalf("resume failed: %v", err)
			}
			if err := checkRecoveryRetentionIdle(opts.Root); err != nil {
				t.Fatal(err)
			}
			for _, file := range plan.Candidates {
				if _, err := os.Stat(file.Path); !os.IsNotExist(err) {
					t.Fatalf("candidate remains after resume: %s: %v", file.Path, err)
				}
			}
		})
	}
}

func TestRecoveryRetentionResumeRejectsChangedInputs(t *testing.T) {
	t.Parallel()
	opts, _ := retentionTestFixture(t)
	plan, err := planRecoveryRetention(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	dir := recoveryRetentionJournalDir(opts.Root)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := recoveryRetentionJournal{Format: 1, Plan: plan}
	if err := writeJSONAtomic(filepath.Join(dir, "plan-"+plan.ID+".json"), journal, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := persistRetentionLedger(opts.Root, plan); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(opts.Root, "bundles")
	checkBlocked := func(want string) {
		t.Helper()
		if err := applyRecoveryRetention(t.Context(), opts, plan); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("resume: got %v, want %q", err, want)
		}
		if !bundleCompleteInDir(archive, bundleIDFor(streamGo, 1)) {
			t.Fatal("invalid resume deleted archive")
		}
	}
	// Files added while the prune was stopped must be considered even
	// though they were absent from the original fingerprint inventory.
	extra := filepath.Join(opts.ExportDir, "incoming")
	writeFile(t, extra, []byte("pending"))
	checkBlocked("retention resume input changed")
	if err := os.Remove(extra); err != nil {
		t.Fatal(err)
	}
	ledger, err := loadRecoveryLedger(opts.Root)
	if err != nil {
		t.Fatal(err)
	}
	ledger.NextSequences[streamGo]++
	if err := writeJSONAtomic(filepath.Join(opts.Root, "recovery-ledger.json"), ledger, 0o600); err != nil {
		t.Fatal(err)
	}
	checkBlocked("retention ledger changed")
	if err := persistRetentionLedger(opts.Root, plan); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(archive, bundleIDFor(streamGo, 2)+".tar.gz"), []byte("changed replay tail"))
	checkBlocked("retention resume input changed")
}

func TestRecoveryRetentionLedgerRejectsCorruptionAndRollback(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"corrupt", "unknown stream", "rollback"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			opts, _ := retentionTestFixture(t)
			plan, err := planRecoveryRetention(t.Context(), opts)
			if err != nil {
				t.Fatal(err)
			}
			if err := applyRecoveryRetention(t.Context(), opts, plan); err != nil {
				t.Fatal(err)
			}
			ledger := recoveryLedger{Format: 1, NextSequences: map[string]int64{streamGo: 1}, PrunedThrough: map[string]int64{}}
			if kind == "unknown stream" {
				ledger.NextSequences = map[string]int64{"unknown": 3}
			}
			if err := writeJSONAtomic(filepath.Join(opts.Root, "recovery-ledger.json"), ledger, 0o600); err != nil {
				t.Fatal(err)
			}
			if kind == "corrupt" {
				writeFile(t, filepath.Join(opts.Root, "recovery-ledger.json"), []byte("broken"))
			}
			if _, err := loadRecoveryLedger(opts.Root); err == nil {
				t.Fatal("invalid ledger accepted")
			}
		})
	}
}

func TestRecoveryRetentionAdvancesCheckpointAcrossPruneCycles(t *testing.T) {
	t.Parallel()
	opts, priv := retentionTestFixture(t)
	first, err := planRecoveryRetention(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyRecoveryRetention(t.Context(), opts, first); err != nil {
		t.Fatal(err)
	}
	oldCheckpoint := opts.Checkpoints[0]
	newCheckpoint := filepath.Join(t.TempDir(), "new-checkpoint")
	if _, err := createRecoveryCheckpoint(t.Context(), checkpointOptions{
		Root: opts.Root, Output: newCheckpoint, Base: oldCheckpoint, PrivateKey: priv,
	}); err != nil {
		t.Fatal(err)
	}
	opts.Checkpoints = []string{newCheckpoint}
	second, err := planRecoveryRetention(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if second.Cutoffs[streamGo] != 2 || len(second.Candidates) != 3 {
		t.Fatalf("second prune plan cutoff %d, candidates %d", second.Cutoffs[streamGo], len(second.Candidates))
	}
	if err := applyRecoveryRetention(t.Context(), opts, second); err != nil {
		t.Fatal(err)
	}
	ledger, err := loadRecoveryLedger(opts.Root)
	if err != nil || ledger.NextSequences[streamGo] != 3 || ledger.PrunedThrough[streamGo] != 2 {
		t.Fatalf("advanced recovery ledger = %+v: %v", ledger, err)
	}
	// The operator must not promise that a retired restore point still has
	// its replay tail once the newer recovery baseline has been applied.
	opts.Checkpoints = []string{oldCheckpoint, newCheckpoint}
	if _, err := planRecoveryRetention(t.Context(), opts); err == nil {
		t.Fatal("retired checkpoint with a pruned tail became eligible again")
	}
}

func TestRecoveryRetentionLegacyStateAndEmptyPlan(t *testing.T) {
	t.Parallel()
	opts, _ := retentionTestFixture(t)
	opts.AllowBootstrap = false
	state := filepath.Join(opts.Root, "low-state.json")
	for _, tc := range []struct{ data, want string }{
		{`{"next_sequence":-1}`, "invalid legacy"},
		{`{"sequences":{"go":0}}`, "invalid low sequence"},
		{`{"next_sequence":3} {}`, "trailing data"},
	} {
		writeFile(t, state, []byte(tc.data))
		if _, err := planRecoveryRetention(t.Context(), opts); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("state %q: expected %q, got %v", tc.data, tc.want, err)
		}
	}
	writeFile(t, state, []byte(`{"next_sequence":3}`))
	initial, err := initialRetentionPlan(opts)
	if err != nil || initial.Tips[streamGo] != 2 {
		t.Fatalf("legacy state lost before reading the archive: %+v, %v", initial.Tips, err)
	}
	plan, err := planRecoveryRetention(t.Context(), opts)
	if err != nil || plan.Tips[streamGo] != 2 || len(plan.Candidates) != 0 {
		t.Fatalf("expected a blocked legacy plan at sequence 2, got %+v, %v", plan, err)
	}
	if err := applyRecoveryRetention(t.Context(), opts, plan); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{recoveryRetentionJournalDir(opts.Root), filepath.Join(opts.Root, "recovery-ledger.json")} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("empty plan created retention state at %s: %v", path, err)
		}
	}
}

func TestRecoveryRetentionRejectsUntrustedJournal(t *testing.T) {
	t.Parallel()
	opts, _ := retentionTestFixture(t)
	plan, err := planRecoveryRetention(t.Context(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := persistRetentionLedger(opts.Root, plan); err != nil {
		t.Fatal(err)
	}
	dir := recoveryRetentionJournalDir(opts.Root)
	mustMkdir(t, dir)
	path := filepath.Join(dir, "plan-"+plan.ID+".json")
	for _, data := range []string{"{", `{"format":1,"complete":true}`} {
		writeFile(t, path, []byte(data))
		if err := applyRecoveryRetention(t.Context(), opts, plan); err == nil {
			t.Fatalf("accepted corrupted journal %q", data)
		}
		if _, err := loadRecoveryLedger(opts.Root); err == nil {
			t.Fatal("corrupt journal permitted startup with unverified ledger")
		}
		if _, err := planRecoveryRetention(t.Context(), opts); err == nil {
			t.Fatal("corrupt journal permitted a second plan")
		}
	}
	if err := os.Rename(path, filepath.Join(dir, "plan-unknown.json")); err != nil {
		t.Fatal(err)
	}
	if err := checkRecoveryRetentionIdle(opts.Root); err == nil || !strings.Contains(err.Error(), "unknown retention journal") {
		t.Fatalf("unexpected journal accepted: %v", err)
	}
	if _, err := loadRecoveryLedger(opts.Root); err == nil || !bundleCompleteInDir(filepath.Join(opts.Root, "bundles"), bundleIDFor(streamGo, 1)) {
		t.Fatal("unexpected journal did not protect the sequence floor and archive")
	}
}

func TestRecoveryRetentionCLIRejectsInvalidInputs(t *testing.T) {
	t.Parallel()
	opts, _ := retentionTestFixture(t)
	dir := t.TempDir()
	key, wrong := filepath.Join(dir, "public.key"), filepath.Join(dir, "wrong.key")
	other, _ := newTestKeys(t)
	for path, pub := range map[string]ed25519.PublicKey{key: opts.PublicKey, wrong: other} {
		if err := writeKeyFile(path, pub, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	saved := filepath.Join(dir, "plan.json")
	plan := []string{
		"--root", opts.Root, "--export-dir", opts.ExportDir, "--checkpoint", opts.Checkpoints[0],
		"--public-key", key, "--output", saved, "--allow-bootstrap",
	}
	apply := []string{"--plan", saved, "--public-key", key}
	run := func(action string, args []string) error {
		return executeRecoveryCommand(t.Context(), "retention", action, args, io.Discard, io.Discard)
	}
	if err := run("plan", plan); err != nil {
		t.Fatal(err)
	}
	if err := run("plan", plan); !errors.Is(err, os.ErrExist) {
		t.Fatalf("existing plan was not protected: %v", err)
	}
	broken := filepath.Join(dir, "corrupt.json")
	writeFile(t, broken, []byte("{"))
	missing := filepath.Join(dir, "missing")
	for _, tc := range []struct {
		action string
		args   []string
		want   string
	}{
		{"plan", nil, "required"},
		{"plan", []string{"extra"}, "unexpected arguments"},
		{"plan", append(plan, "--output", filepath.Join(missing, "plan")), "missing"},
		{"plan", append(plan, "--receiver-floor", "go=-1"), "invalid receiver floor"},
		{"plan", append(plan, "--checkpoint", opts.Checkpoints[0]), "duplicate retained checkpoint"},
		{"plan", append(plan, "--root", missing), "missing"},
		{"plan", append(plan, "--export-dir", key), "not a directory"},
		{"plan", append(plan, "--checkpoint", missing), "missing"},
		{"apply", nil, "required"},
		{"apply", []string{"extra"}, "unexpected arguments"},
		{"apply", append(apply, "--plan", missing), "missing"},
		{"apply", append(apply, "--plan", broken), "decode retention plan"},
		{"apply", append(apply, "--public-key", missing), "missing"},
		{"apply", append(apply, "--public-key", wrong), "public key does not match"},
	} {
		if err := run(tc.action, tc.args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %v: got %v, want %q", tc.action, tc.args, err, tc.want)
		}
	}
	writeFile(t, filepath.Join(opts.ExportDir, diodeHeartbeatFileName), []byte("changed"))
	if err := run("apply", apply); err == nil || !strings.Contains(err.Error(), "stale") {
		t.Fatalf("stale plan: %v", err)
	}
	writeFile(t, saved, []byte("{}"))
	if err := run("apply", apply); err == nil || !strings.Contains(err.Error(), "plan ID") {
		t.Fatalf("altered plan: %v", err)
	}
	if !bundleCompleteInDir(filepath.Join(opts.Root, "bundles"), bundleIDFor(streamGo, 1)) {
		t.Fatal("unsuccessful CLI apply removed archived data")
	}
}
