package auth

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// sessionCookieChunk is the token length one cookie holds. Browsers drop cookies over 4096
// bytes, some counting the attributes too, and an ML-DSA-65 signature alone takes 4412.
const sessionCookieChunk = 3800

// sessionCookiePart names the i-th session cookie: nb_session, nb_session_1, nb_session_2, ...
func sessionCookiePart(i int) string {
	if i == 0 {
		return SessionCookieName
	}
	return SessionCookieName + "_" + strconv.Itoa(i)
}

// IsSessionCookie reports whether name belongs to the proxy's session cookies.
func IsSessionCookie(name string) bool {
	if name == SessionCookieName {
		return true
	}
	part, ok := strings.CutPrefix(name, SessionCookieName+"_")
	if !ok {
		return false
	}
	i, err := strconv.ParseUint(part, 10, 16)
	return err == nil && i > 0
}

// SetSessionCookies stores the session token in as many cookies as it needs, with secure
// defaults, and expires further parts the browser still holds from a longer token.
func SetSessionCookies(w http.ResponseWriter, r *http.Request, token string, expiration time.Duration) {
	if expiration == 0 {
		expiration = DefaultSessionExpiry
	}
	set := func(i int, value string, maxAge int) {
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookiePart(i),
			Value:    value,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   maxAge,
		})
	}

	parts := 0
	for ; token != "" || parts == 0; parts++ {
		n := min(len(token), sessionCookieChunk)
		set(parts, token[:n], int(expiration.Seconds()))
		token = token[n:]
	}
	for ; ; parts++ {
		if _, err := r.Cookie(sessionCookiePart(parts)); err != nil {
			return
		}
		set(parts, "", -1)
	}
}

// SessionTokenFromCookies joins the session token from the request's cookies, or returns an
// empty string when there is none.
func SessionTokenFromCookies(r *http.Request) string {
	var token strings.Builder
	for i := 0; ; i++ {
		c, err := r.Cookie(sessionCookiePart(i))
		if err != nil {
			return token.String()
		}
		token.WriteString(c.Value)
	}
}
