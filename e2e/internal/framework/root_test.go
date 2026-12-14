//go:build e2e

package framework

import (
	"strings"
	"testing"
)

func TestRootFromExternalWorkingDirectory(t *testing.T) {
	root, err := Root()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	t.Setenv(e2eRootEnvironmentVariable, root)
	got, err := Root()
	if err != nil || got != root {
		t.Fatalf("Root() = %q, %v; want %q", got, err, root)
	}
}

func TestRootRejectsInvalidConfiguredDirectory(t *testing.T) {
	t.Setenv(e2eRootEnvironmentVariable, t.TempDir())
	if _, err := Root(); err == nil || !strings.Contains(err.Error(), e2eRootEnvironmentVariable) {
		t.Fatalf("Root() error = %v, want invalid configured root", err)
	}
}
