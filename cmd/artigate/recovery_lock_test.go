//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryLockExcludesContainerRepair(t *testing.T) {
	root := t.TempDir()
	release, err := acquireRecoveryRootLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release() }()
	var stdout, stderr bytes.Buffer
	if code := runContainersCheck([]string{"--root", root, "--repair"}, &stdout, &stderr); code == 0 {
		t.Fatal("container repair ran while backup or server held the root lock")
	}
}

func TestRecoveryRootLock(t *testing.T) {
	root := t.TempDir()
	release, err := acquireRecoveryRootLock(root)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := acquireRecoveryRootLock(root); err == nil {
		_ = other()
		t.Fatal("second process could acquire an occupied root")
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	release, err = acquireRecoveryRootLock(root)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = release() }()
}

func TestRecoveryRootLockRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(root, ".artigate.lock")); err != nil {
		t.Fatal(err)
	}
	if release, err := acquireRecoveryRootLock(root); err == nil {
		_ = release()
		t.Fatal("accepted a symlink lock")
	}
}

func TestRecoveryServerRootLocks(t *testing.T) {
	t.Parallel()
	pub, priv := newTestKeys(t)
	keys := t.TempDir()
	low := LowConfig{Root: t.TempDir(), ExportDir: t.TempDir(), PrivateKeyPath: filepath.Join(keys, "private")}
	high := HighConfig{Root: t.TempDir(), Landing: t.TempDir(), PublicKeyPath: filepath.Join(keys, "public")}

	if _, _, err := openLowServerRoot(low); !os.IsNotExist(err) {
		t.Fatalf("missing private key: %v", err)
	}
	if _, _, err := openHighServerRoot(high); !os.IsNotExist(err) {
		t.Fatalf("missing public key: %v", err)
	}
	if err := writeKeyFile(low.PrivateKeyPath, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeKeyFile(high.PublicKeyPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	// Startup must release the exclusive lock when the state cannot be
	// opened, so offline recovery can immediately repair the repository.
	lowState := filepath.Join(low.Root, "low-state.json")
	highState := filepath.Join(high.Root, "import-state.json")
	writeFile(t, lowState, []byte("{"))
	writeFile(t, highState, []byte("{"))
	if _, _, err := openLowServerRoot(low); err == nil {
		t.Fatal("low server opened malformed state")
	}
	if _, _, err := openHighServerRoot(high); err == nil {
		t.Fatal("high server opened malformed state")
	}
	for _, name := range []string{lowState, highState} {
		release, err := lockExistingRecoveryRoot(filepath.Dir(name))
		if err != nil {
			t.Fatalf("startup leaked the lock on %s: %v", name, err)
		}
		writeFile(t, name, []byte("{}"))
		if err := release(); err != nil {
			t.Fatal(err)
		}
	}

	ls, unlockLow, err := openLowServerRoot(low)
	if err != nil {
		t.Fatal(err)
	}
	defer unlockLow()
	defer ls.Close()
	_, unlockHigh, err := openHighServerRoot(high)
	if err != nil {
		t.Fatal(err)
	}
	defer unlockHigh()
	if _, _, err := openLowServerRoot(low); err == nil {
		t.Fatal("second low server opened locked root")
	}
	if _, _, err := openHighServerRoot(high); err == nil {
		t.Fatal("second high server opened locked root")
	}
	for _, root := range []string{low.Root, high.Root, "", lowState} {
		if release, err := acquireRecoveryRootLock(root); err == nil {
			_ = release()
			t.Errorf("offline recovery accepted occupied or invalid root %q", root)
		}
	}
}
