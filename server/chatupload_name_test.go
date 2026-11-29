package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUniqueUploadPathSuffixesCollisions(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "note.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "note-1.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}
	uploads, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer uploads.Close()
	f, got, err := createChatUpload(uploads, "note.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if filepath.Base(got) != "note-2.txt" {
		t.Fatalf("got %s", got)
	}
}

func TestUniqueUploadPathStopsOnUnstorableName(t *testing.T) {
	dir := t.TempDir()
	name := strings.Repeat("a", 300) + ".txt"
	uploads, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer uploads.Close()
	if f, _, err := createChatUpload(uploads, name); err == nil {
		f.Close()
		t.Fatal("an overlong file name must not be searched forever")
	}
}
