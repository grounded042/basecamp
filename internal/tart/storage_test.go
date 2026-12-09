package tart

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testTartHome = "/Volumes/Basecamp/tart"
	testUUID     = "12345678-1234-ABCD-1234-123456789ABC"
)

func TestStorageNoticeDoesNotFailAJob(t *testing.T) {
	logErr := errors.New("diagnostic storage unavailable")
	ctx := WithStorageNotice(t.Context(), func(string) error { return logErr })
	if err := storageNotice(ctx, "low free space", nil); err != nil {
		t.Fatalf("a warning became a job failure: %v", err)
	}
	storageErr := errors.New("worker storage unavailable")
	if err := storageNotice(ctx, "", storageErr); !errors.Is(err, storageErr) || errors.Is(err, logErr) {
		t.Fatalf("unexpected storage error: %v", err)
	}
}

func TestStorageConfig(t *testing.T) {
	for _, name := range []string{"TART_HOME", volumeUUIDEnv, warnFreeEnv, minFreeEnv} {
		t.Setenv(name, "")
	}
	if cfg, err := storageFromEnv(); cfg != nil || err != nil {
		t.Fatalf("unset storage = %#v, %v", cfg, err)
	}
	t.Setenv("TART_HOME", testTartHome)
	if _, err := storageFromEnv(); err == nil {
		t.Fatal("TART_HOME without identity was accepted")
	}
	t.Setenv(volumeUUIDEnv, testUUID)
	cfg, err := storageFromEnv()
	if err != nil || cfg.home != testTartHome || cfg.warnGB != 150 || cfg.minGB != 100 {
		t.Fatalf("default external storage = %#v, %v", cfg, err)
	}
	t.Setenv(warnFreeEnv, "200")
	t.Setenv(minFreeEnv, "125")
	cfg, err = storageFromEnv()
	if err != nil || cfg.warnGB != 200 || cfg.minGB != 125 {
		t.Fatalf("custom thresholds = %#v, %v", cfg, err)
	}
	for _, invalid := range []string{"201", "0", "-1", "100GiB"} {
		t.Setenv(minFreeEnv, invalid)
		if _, err := storageFromEnv(); err == nil {
			t.Errorf("invalid minimum %q was accepted", invalid)
		}
	}
}

func TestStorageRefusesMissingHome(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing")
	cfg := storageConfig{home: filepath.Join(path, "tart")}
	root, _, err := cfg.open()
	if root != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing storage = %v, %v", root, err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("storage validation created a mountpoint: %v", err)
	}
}

func TestStorageVolumeAndCapacity(t *testing.T) {
	cfg := storageConfig{home: testTartHome, uuid: strings.ToLower(testUUID), minGB: 100, warnGB: 150}
	for _, tc := range []struct {
		name, mount, uuid string
		freeBytes         uint64
		wantErr, wantWarn string
	}{
		{"unmounted parent directory", "/System/Volumes/Data", testUUID, 500 * gb, "mount", ""},
		{"wrong volume", "/Volumes/Basecamp", "87654321-1234-abcd-1234-123456789abc", 500 * gb, "UUID", ""},
		{"below minimum", "/Volumes/Basecamp", testUUID, 100*gb - 1, "100 GB minimum", ""},
		{"at minimum", "/Volumes/Basecamp", testUUID, 100 * gb, "", "150 GB"},
		{"below warning", "/Volumes/Basecamp", testUUID, 150*gb - 1, "", "150 GB"},
		{"at warning", "/Volumes/Basecamp", testUUID, 150 * gb, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			warning, err := cfg.checkVolume(tc.mount, tc.uuid, tc.freeBytes)
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("error = %v, want %q", err, tc.wantErr)
			}
			if !strings.Contains(warning, tc.wantWarn) || (warning == "") != (tc.wantWarn == "") {
				t.Errorf("warning = %q, want %q", warning, tc.wantWarn)
			}
		})
	}
}

func TestTartCommandsUsePrivateInventory(t *testing.T) {
	t.Setenv("BASECAMP_TEST_SECRET", "must-not-inherit")
	for _, external := range []bool{false, true} {
		w := &worker{tart: "/usr/bin/printenv", dir: t.TempDir()}
		wantHome := filepath.Join(w.dir, "tart")
		if external {
			base := t.TempDir()
			root, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { root.Close() })
			if err := w.useStorage(root); err != nil {
				t.Fatal(err)
			}
			wantHome = w.tartHome()
			if filepath.Dir(wantHome) != base || wantHome == base {
				t.Fatalf("job inventory %q is outside configured base %q", wantHome, base)
			}
		}
		for _, args := range [][]string{{"--version"}, {"create"}, {"set"}, {"run"}, {"stop"}, {"delete"}} {
			cmd, err := w.command(context.Background(), args...)
			if err != nil {
				t.Fatal(err)
			}
			want := "HOME=" + w.dir + "\nTART_HOME=" + wantHome + "\nTMPDIR=" + w.dir + "\nPATH=" + filepath.Join(w.dir, "bin") + "\nLC_ALL=C"
			if got := strings.Join(cmd.Env, "\n"); got != want {
				t.Errorf("%v environment = %q, want %q", args, got, want)
			}
		}
		if filepath.Dir(w.vmPath("control.sock")) != filepath.Join(wantHome, "vms", vmName) {
			t.Fatal("control socket does not follow Tart inventory")
		}
		cmd, err := w.command(context.Background(), "TART_HOME")
		if err != nil {
			t.Fatal(err)
		}
		output, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(output)) != wantHome {
			t.Fatalf("child got %q, %v, want %q", output, err, wantHome)
		}
		if err := w.Destroy(context.Background()); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(wantHome); !os.IsNotExist(err) {
			t.Fatalf("inventory still present after cleanup: %v", err)
		}
	}
}

func TestExternalTartDirectoryCannotBeReplaced(t *testing.T) {
	base := t.TempDir()
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	w := &worker{tart: "/usr/bin/printenv", dir: t.TempDir()}
	if err := w.useStorage(root); err != nil {
		t.Fatal(err)
	}
	home := w.tartHome()
	if err := os.Rename(home, home+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if cmd, err := w.bootCommand(t.Context(), "input", "result"); err == nil || cmd != nil {
		t.Fatalf("boot on replaced inventory = %v, %v", cmd, err)
	}
	if err := w.Destroy(t.Context()); err == nil {
		t.Fatal("cleanup accepted a replaced inventory")
	}
	for _, path := range []string{home, home + "-old"} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("cleanup touched %s: %v", path, err)
		}
	}
}

func TestStorageDirectoryPermissions(t *testing.T) {
	dir := t.TempDir()
	for _, mode := range []os.FileMode{0o700, 0o750, 0o777, 0o600} {
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkStorageOwner(info); (err == nil) != (mode == 0o700) {
			t.Errorf("mode %o validation = %v", mode, err)
		}
	}
}
