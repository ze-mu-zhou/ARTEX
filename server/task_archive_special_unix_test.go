//go:build unix

package server

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	pgdb "github.com/Autumn-27/artex/db"
)

// A named pipe or a socket left in the task workspace by a command must not
// make the archive unrestorable, nor stop the task from being archived.
func TestTaskArchiveSkipsSpecialFiles(t *testing.T) {
	t.Run("backpipe", func(t *testing.T) {
		testArchiveSkipsSpecialFile(t, "backpipe", func(path string) error {
			return syscall.Mkfifo(path, 0o600)
		})
	})
	t.Run("ctl.sock", func(t *testing.T) {
		testArchiveSkipsSpecialFile(t, "ctl.sock", func(path string) error {
			ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				return err
			}
			ln.SetUnlinkOnClose(false)
			return ln.Close()
		})
	})
}

func testArchiveSkipsSpecialFile(t *testing.T, name string, create func(string) error) {
	t.Helper()
	dataDir := t.TempDir()
	taskID := "42"
	relativeRunDir := filepath.Join("tasks", taskID, "main")
	runDir := filepath.Join(dataDir, relativeRunDir)
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	evidence := filepath.Join(runDir, "evidence.txt")
	if err := os.WriteFile(evidence, []byte("task evidence"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dataDir) // A relative socket path fits macOS sun_path.
	if err := create(filepath.Join(relativeRunDir, name)); err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EOPNOTSUPP) {
			t.Skipf("create %s: %v", name, err)
		}
		t.Fatal(err)
	}

	stage, err := stageTaskArchiveFiles(dataDir, 1, taskID, 7)
	if err != nil {
		t.Fatal(err)
	}
	archivePath := taskArchivePath(dataDir, 1, taskID)
	snapshot := &pgdb.TaskArchiveSnapshot{FormatVersion: pgdb.TaskArchiveFormatVersion, TaskID: 42, ExplorationID: 7}
	_, _, checksum, err := writeTaskArchivePackage(archivePath, stage.payload, snapshot)
	if err != nil {
		t.Fatalf("the task could not be archived: %v", err)
	}
	if err := stage.commit(); err != nil {
		t.Fatal(err)
	}
	extracted := filepath.Join(dataDir, "restore")
	if err := extractTaskArchivePackage(archivePath, checksum, extracted); err != nil {
		t.Fatalf("the archive of the task cannot be restored: %v", err)
	}
	installed, err := installTaskArchiveFiles(dataDir, extracted, taskID, 1, ExecPrivilege{})
	if err != nil {
		t.Fatal(err)
	}
	if err := installed.commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(evidence); err != nil || string(got) != "task evidence" {
		t.Fatalf("restored %s = %q, %v", evidence, got, err)
	}
	if _, err := os.Lstat(filepath.Join(runDir, name)); !os.IsNotExist(err) {
		t.Fatalf("expected %s to be absent after restore, got %v", name, err)
	}
}
