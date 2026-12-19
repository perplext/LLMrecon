package repository

import (
	"strings"
	"testing"
)

func TestFactory_RemovedTypesReturnClearError(t *testing.T) {
	for _, typ := range []RepositoryType{GitLab, Database, S3} {
		repo, err := Create(NewConfig(typ, "x", "https://repo.example.invalid"))
		if err == nil || repo != nil {
			t.Fatalf("%s: want error, got repo=%v err=%v", typ, repo, err)
		}
		want := string(typ) + " repositories were removed in v0.16.0; see attic/v0-16-0-unreached"
		if err.Error() != want {
			t.Errorf("%s: error = %q, want %q", typ, err, want)
		}
	}
}

func TestFactory_KeptTypesStillRegistered(t *testing.T) {
	for _, typ := range []RepositoryType{GitHub, LocalFS, HTTP} {
		if _, ok := DefaultFactory.registeredTypes[typ]; !ok {
			t.Errorf("%s is not registered", typ)
		}
	}
	if _, err := Create(NewConfig("nosuch", "x", "")); err == nil || !strings.Contains(err.Error(), "unsupported repository type") {
		t.Errorf("unknown type: err = %v", err)
	}
}
