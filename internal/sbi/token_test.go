package sbi

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

func h2cServer(t *testing.T, h http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(h2c.NewHandler(h, &http2.Server{}))
	t.Cleanup(srv.Close)
	return srv
}

// tokenLab has an NRF that gives the tokens t1, t2, ... and a producer.
type tokenLab struct {
	*TokenClient
	url     string // of the producer
	asked   atomic.Int32
	answer  func(n int32) (int, string)
	mu      sync.Mutex
	got     []string // Authorization headers at the producer
	produce func(w http.ResponseWriter, r *http.Request)
}

func newTokenLab(t *testing.T) *tokenLab {
	l := &tokenLab{
		answer: func(n int32) (int, string) {
			return 200, fmt.Sprintf(`{"access_token":"t%d","token_type":"Bearer","expires_in":60}`, n)
		},
		produce: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) },
	}
	nrf := h2cServer(t, func(w http.ResponseWriter, r *http.Request) {
		// The body is the one TS 29.510 table 6.3.5.2.2-1 describes.
		body, _ := io.ReadAll(r.Body)
		const want = "grant_type=client_credentials&nfInstanceId=ausf-1&nfType=AUSF&scope=nudm-ueau&targetNfType=UDM"
		if r.Method != "POST" || r.URL.Path != "/oauth2/token" || string(body) != want ||
			r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || r.Header.Get("Authorization") != "" {
			t.Errorf("token request: %s %s %v %s", r.Method, r.URL, r.Header, body)
		}
		status, answer := l.answer(l.asked.Add(1))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		io.WriteString(w, answer)
	})
	producer := h2cServer(t, func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.got = append(l.got, r.Header.Get("Authorization"))
		l.mu.Unlock()
		l.produce(w, r)
	})
	l.url = producer.URL
	l.TokenClient = NewTokenClient(mustClient(config.SBIClientConfig{}), nrf.URL+"/", "AUSF", "ausf-1")
	return l
}

func (l *tokenLab) send(ctx context.Context) (int, error) {
	resp, err := l.Do(ctx, "UDM", "nudm-ueau", func() (*http.Request, error) {
		return http.NewRequestWithContext(ctx, "POST", l.url, strings.NewReader("body"))
	})
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func TestTokenReusedUntilItExpires(t *testing.T) {
	l := newTokenLab(t)
	now := time.Now()
	l.now = func() time.Time { return now }
	for _, step := range []time.Duration{0, 59 * time.Second, time.Second} {
		now = now.Add(step)
		if code, err := l.send(context.Background()); code != 204 || err != nil {
			t.Fatalf("%d %v", code, err)
		}
	}
	if got := strings.Join(l.got, ","); got != "Bearer t1,Bearer t1,Bearer t2" {
		t.Errorf("sent %s", got)
	}
}

func TestTokenAskedForOnce(t *testing.T) {
	l := newTokenLab(t)
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if code, err := l.send(context.Background()); code != 204 || err != nil {
				t.Errorf("%d %v", code, err)
			}
		}()
	}
	wg.Wait()
	if n := l.asked.Load(); n != 1 {
		t.Errorf("%d token requests, want 1", n)
	}
}

// TS 29.500 §6.7.3.
func TestTokenRefused(t *testing.T) {
	refuse := func(status int, challenge string, tokens ...string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if string(body) != "body" {
				t.Errorf("body %q", body)
			}
			for _, tok := range tokens {
				if r.Header.Get("Authorization") == "Bearer "+tok {
					if challenge != "" {
						w.Header().Set("WWW-Authenticate", challenge)
					}
					w.WriteHeader(status)
					return
				}
			}
			w.WriteHeader(204)
		}
	}
	const bearer = `Bearer realm="http://udm/nudm-ueau/v1", error="invalid_token"`
	for name, c := range map[string]struct {
		produce func(http.ResponseWriter, *http.Request)
		code    int
		sent    string
	}{
		"new token helps":      {refuse(401, bearer, "t1"), 204, "Bearer t1,Bearer t2"},
		"403 with a challenge": {refuse(403, bearer, "t1"), 204, "Bearer t1,Bearer t2"},
		"only one more try":    {refuse(401, bearer, "t1", "t2"), 401, "Bearer t1,Bearer t2"},
		"403 of the service":   {refuse(403, "", "t1"), 403, "Bearer t1"},
		"another scheme":       {refuse(401, "Basic realm=x", "t1"), 401, "Bearer t1"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newTokenLab(t)
			l.produce = c.produce
			code, err := l.send(context.Background())
			if got := strings.Join(l.got, ","); code != c.code || err != nil || got != c.sent {
				t.Errorf("%d %v, sent %s", code, err, got)
			}
		})
	}

	t.Run("the same token again", func(t *testing.T) {
		l := newTokenLab(t)
		l.answer = func(int32) (int, string) { return 200, `{"access_token":"t1","token_type":"Bearer"}` }
		l.produce = refuse(401, bearer, "t1")
		if _, err := l.send(context.Background()); err == nil || len(l.got) != 1 {
			t.Errorf("%v, sent %v", err, l.got)
		}
	})
}

func TestTokenNotGiven(t *testing.T) {
	for name, c := range map[string]struct {
		status   int
		answer   string
		noAnswer bool
	}{
		"refused":       {400, `{"error":"unauthorized_client"}`, false},
		"unavailable":   {503, ``, true},
		"no token":      {200, `{"token_type":"Bearer"}`, false},
		"other type":    {200, `{"access_token":"t1","token_type":"mac"}`, false},
		"header split":  {200, `{"access_token":"t1\r\nX: y","token_type":"Bearer"}`, false},
		"other scope":   {200, `{"access_token":"t1","token_type":"Bearer","scope":"nudm-sdm"}`, false},
		"not JSON":      {200, `x`, false},
		"far too large": {200, strings.Repeat(" ", maxTokenAnswer) + `{"access_token":"t1","token_type":"Bearer"}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			l := newTokenLab(t)
			l.answer = func(int32) (int, string) { return c.status, c.answer }
			_, err := l.send(context.Background())
			if err == nil || errors.Is(err, ErrNoAnswer) != c.noAnswer || errors.Is(err, ErrNoToken) == c.noAnswer || len(l.got) != 0 {
				t.Errorf("%v, sent %v", err, l.got)
			}
			if err != nil && strings.Contains(err.Error(), "t1") {
				t.Errorf("the token is in the error: %v", err)
			}
			// A failure is not kept.
			l.answer = func(int32) (int, string) {
				return 200, `{"access_token":"t1","token_type":"bearer","scope":"x nudm-ueau"}`
			}
			if code, err := l.send(context.Background()); code != 204 || err != nil {
				t.Errorf("after it: %d %v", code, err)
			}
		})
	}

	t.Run("NRF down", func(t *testing.T) {
		l := newTokenLab(t)
		l.nrf = "http://127.0.0.1:1"
		if _, err := l.send(context.Background()); !errors.Is(err, ErrNoAnswer) {
			t.Error(err)
		}
	})
	t.Run("NRF hangs", func(t *testing.T) {
		l := newTokenLab(t)
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		l.answer = func(int32) (int, string) { <-release; return 500, "" }
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		var wg sync.WaitGroup
		for range 2 { // the second waits for the first
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := l.send(ctx); !errors.Is(err, ErrNoAnswer) {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
	})
}

func TestTokenExpiry(t *testing.T) {
	sent := time.Unix(1000, 0)
	jwt := "h." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":5000}`)) + ".s"
	sec := func(n int64) *int64 { return &n }
	for name, c := range map[string]struct {
		token string
		in    *int64
		want  time.Time
	}{
		"expires_in first": {jwt, sec(60), time.Unix(1060, 0)},
		"exp":              {jwt, nil, time.Unix(5000, 0)},
		"neither":          {"opaque", nil, time.Time{}},
		"huge":             {jwt, sec(1 << 62), time.Unix(1000+1<<31-1, 0)},
	} {
		if got := tokenExpiry(c.token, c.in, sent); !got.Equal(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// The token request goes through the SCP too (TS 29.500 §6.10.5.1).
func TestTokenThroughSCP(t *testing.T) {
	scp := h2cServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth2/token" || r.Header.Get("3gpp-Sbi-Target-apiRoot") != "http://nrf.example.org:7777" {
			t.Errorf("%s %v", r.URL, r.Header)
		}
		io.WriteString(w, `{"access_token":"t1","token_type":"Bearer","expires_in":60}`)
	})
	c := NewTokenClient(mustClient(config.SBIClientConfig{Mode: RoutingModeSCP, SCPAddress: scp.URL}), "http://nrf.example.org:7777", "AUSF", "ausf-1")
	if token, err := c.get(context.Background(), tokenKey{"UDM", "nudm-ueau"}, ""); token != "t1" || err != nil {
		t.Error(token, err)
	}
}
