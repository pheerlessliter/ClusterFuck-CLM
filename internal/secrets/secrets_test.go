package secrets

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBox(t *testing.T) {
	file := filepath.Join(t.TempDir(), "master.key")
	first, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info.Mode(), err)
	}
	sealed := first.Seal([]byte("hello"), "record 1")

	again, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := again.Open(sealed, "record 1"); err != nil || string(got) != "hello" {
		t.Fatal(string(got), err)
	}
	if _, err := again.Open(sealed, "record 2"); err == nil {
		t.Error("opened with another record's context")
	}
	other, err := New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(sealed, "record 1"); err == nil {
		t.Error("opened with another key")
	}
}
