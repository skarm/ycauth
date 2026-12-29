package pgxiam_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/skarm/ycauth"
	"github.com/skarm/ycauth/imds"
	"github.com/skarm/ycauth/pgxiam"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPoolWithCachedMetadataTokens(t *testing.T) {
	t.Parallel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			t.Error("missing metadata header")
		}
		n := requests.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "60")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		fmt.Fprintf(w, `{"access_token":"token-%d","expires_in":3600}`, n)
	}))
	defer server.Close()

	source, err := imds.New(imds.WithEndpoint(server.URL))
	if err != nil {
		t.Fatal(err)
	}
	cache, err := ycauth.NewCache(source, ycauth.CacheConfig{})
	if err != nil {
		t.Fatal(err)
	}
	config, err := pgxpool.ParseConfig("postgres://service-account-id:static@localhost/database")
	if err != nil {
		t.Fatal(err)
	}
	pgxiam.ConfigurePool(config, cache)
	for _, suppressed := range []bool{false, true} {
		conn := config.ConnConfig.Copy()
		err := config.BeforeConnect(t.Context(), conn)
		apiErr, ok := errors.AsType[*ycauth.APIError](err)
		if !ok || apiErr.StatusCode != http.StatusTooManyRequests || errors.Is(err, ycauth.ErrBackoff) != suppressed {
			t.Fatalf("BeforeConnect error = %v, want HTTP 429 with backoff=%t", err, suppressed)
		}
		if conn.Password != "static" {
			t.Fatal("failed connection changed password")
		}
	}

	for _, want := range []string{"token-2", "token-3"} {
		cache.Invalidate()
		for range 2 {
			conn := config.ConnConfig.Copy()
			if err := config.BeforeConnect(t.Context(), conn); err != nil {
				t.Fatal(err)
			}
			if conn.Password != want || config.ConnConfig.Password != "static" {
				t.Fatal("unexpected connection or base password")
			}
		}
	}
	if got := requests.Load(); got != 3 {
		t.Fatalf("metadata requests = %d, want 3", got)
	}
}
