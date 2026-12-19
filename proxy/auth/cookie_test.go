package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// browser keeps cookies the way a browser does: oversized ones are dropped, expired ones removed.
type browser map[string]string

func (b browser) request() *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	for name, value := range b {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	return r
}

func (b browser) login(t *testing.T, token string) {
	t.Helper()
	w := httptest.NewRecorder()
	SetSessionCookies(w, b.request(), token, time.Hour)
	for _, line := range w.Header().Values("Set-Cookie") {
		require.LessOrEqual(t, len(line), 4096, "browsers drop cookies over 4096 bytes")
	}
	for _, c := range w.Result().Cookies() {
		assert.True(t, c.HttpOnly && c.Secure && c.SameSite == http.SameSiteLaxMode && c.Path == "/", c.Name)
		if c.MaxAge < 0 {
			delete(b, c.Name)
			continue
		}
		b[c.Name] = c.Value
	}
}

func TestSessionCookies(t *testing.T) {
	b := browser{"app": "keep"}
	assert.Empty(t, SessionTokenFromCookies(b.request()))

	long := strings.Repeat("a", 2*sessionCookieChunk) + "z"
	for _, token := range []string{"short", long, strings.Repeat("b", sessionCookieChunk), long, "short"} {
		b.login(t, token)
		assert.Equal(t, token, SessionTokenFromCookies(b.request()))
	}
	assert.Equal(t, browser{"app": "keep", SessionCookieName: "short"}, b, "parts of the longer token must be gone")
}

func TestIsSessionCookie(t *testing.T) {
	for name, want := range map[string]bool{
		"nb_session": true, "nb_session_1": true, "nb_session_12": true,
		"nb_session_": false, "nb_session_0": false, "nb_session_code": false, "nb_session_-1": false,
		"nb_session2": false, "my_nb_session": false,
	} {
		assert.Equal(t, want, IsSessionCookie(name), name)
	}
}
