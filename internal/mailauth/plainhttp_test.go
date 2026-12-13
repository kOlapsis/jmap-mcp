package mailauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikluko/jmap"
	"golang.org/x/oauth2"

	"github.com/kOlapsis/jmap-mcp/internal/netguard"
)

func TestBearerNotSentOverPlainHTTP(t *testing.T) {
	var leaked atomic.Value // the Authorization header the plain http server received
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Store(r.Header.Get("Authorization")) }))
	defer api.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"capabilities":{"urn:ietf:params:jmap:core":{}},"accounts":{},"primaryAccounts":{},"username":"a","state":"s",
			"apiUrl":"http://mail.example.com/api"}`)
	}))
	defer srv.Close()
	secure, _ := url.Parse(srv.URL)
	clear, _ := url.Parse(api.URL)
	e := NewEnv(netguard.Options{AllowPrivate: true, InsecureTLS: true, Resolve: map[string]string{
		"mail.example.com:443": secure.Host, "mail.example.com:80": clear.Host,
	}})
	cfg := &oauth2.Config{ClientID: "c", Endpoint: oauth2.Endpoint{TokenURL: "https://mail.example.com/token"}}
	c := e.Client(cfg, &oauth2.Token{AccessToken: "secret", Expiry: time.Now().Add(time.Hour)}, "https://mail.example.com/session", nil)
	if _, err := c.Do(context.Background(), &jmap.Request{}); !errors.Is(err, netguard.ErrBlocked) {
		t.Errorf("API request over plain http: %v", err)
	}
	if got := leaked.Load(); got != nil {
		t.Fatalf("the plain http server received a request, with Authorization %q", got)
	}
}
