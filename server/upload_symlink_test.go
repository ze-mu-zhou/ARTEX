package server

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenUploadFileCreatesAndOverwritesRegularFile(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for _, body := range []string{"initial", "new"} {
		f, err := openUploadFileNoFollow(root, "upload")
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.WriteString(body)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			t.Fatalf("write upload: %v, close: %v", err, closeErr)
		}
		got, err := root.ReadFile("upload")
		if err != nil || string(got) != body {
			t.Fatalf("read upload = %q, %v; want %q", got, err, body)
		}
	}
}

func TestOpenUploadFileNoFollowRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret")
	if err := os.WriteFile(target, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if f, err := openUploadFileNoFollow(root, filepath.Base(link)); err == nil {
		_ = f.Close()
		t.Fatal("openUploadFileNoFollow accepted a symlink")
	}
	body, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "keep" {
		t.Fatalf("target changed to %q", body)
	}
}

func TestUniqueUploadPathSkipsDanglingSymlink(t *testing.T) {
	dir := t.TempDir()
	dangling := filepath.Join(dir, "note.txt")
	if err := os.Symlink(filepath.Join(dir, "nonexistent"), dangling); err != nil {
		t.Skipf("symlink: %v", err)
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
	if filepath.Base(got) != "note-1.txt" {
		t.Fatalf("got %s, want note-1.txt", got)
	}
}
