package startdispatch

import (
	"strings"
	"testing"
)

func TestLocalReferenceConfig(t *testing.T) {
	good := "postgres://runtime_dev:" + strings.Repeat("a", 64) + "@127.0.0.1:5432/runtime_dev?sslmode=disable"
	for _, tc := range []struct {
		dsn, address, tenant string
		valid                bool
	}{
		{good, "127.0.0.1:7233", "tenant-dev", true},
		{good, "localhost:7233", "tenant-dev", false},
		{good, "127.0.0.1:07233", "tenant-dev", false},
		{good, "127.0.0.1:65536", "tenant-dev", false},
		{good, "127.0.0.1:7233", "", false},
		{good, "127.0.0.1:7233", "tenant\nother", false},
		{strings.Replace(good, "127.0.0.1", "localhost", 1), "127.0.0.1:7233", "tenant-dev", false},
		{strings.Replace(good, "/runtime_dev?", "/postgres?", 1), "127.0.0.1:7233", "tenant-dev", false},
		{good + "&search_path=other", "127.0.0.1:7233", "tenant-dev", false},
		{good + "&sslmode=disable", "127.0.0.1:7233", "tenant-dev", false},
		{strings.Replace(good, strings.Repeat("a", 64), "password", 1), "127.0.0.1:7233", "tenant-dev", false},
	} {
		cfg, err := LocalReferenceConfig(tc.dsn, tc.address, tc.tenant)
		if (err == nil) != tc.valid {
			t.Fatal("local reference config accepted or rejected unexpected input")
		}
		if tc.valid && (cfg.MaxConns != 8 || cfg.ConnConfig.RuntimeParams["search_path"] != "public") {
			t.Fatal("incorrect isolated pool settings")
		}
	}
}
