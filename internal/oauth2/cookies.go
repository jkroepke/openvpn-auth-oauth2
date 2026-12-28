package oauth2

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
)

// loginCookies returns the names of the cookies that the OIDC library uses to
// tie a callback to the browser that started the login.
func loginCookies() []string {
	return []string{"state", "pkce"}
}

// withLoginCookies gives every login its own cookies. The OIDC library uses
// fixed names, so a second login in the same browser would replace the cookies
// of the first one. On the wire, the names get a suffix derived from the state.
func withLoginCookies(encryptedState string, next http.Handler) http.Handler {
	sum := sha256.Sum256([]byte(encryptedState))
	suffix := "-" + hex.EncodeToString(sum[:8])

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(&loginCookieWriter{ResponseWriter: w, suffix: suffix}, restoreLoginCookies(r, suffix))
	})
}

// restoreLoginCookies returns r with the cookies of this login under the names
// that the OIDC library reads. Without them, r is returned unchanged.
func restoreLoginCookies(r *http.Request, suffix string) *http.Request {
	restored := make(map[string]string)

	for _, name := range loginCookies() {
		if cookie, err := r.Cookie(name + suffix); err == nil {
			restored[name] = cookie.Value
		}
	}

	if len(restored) == 0 {
		return r
	}

	cookies := r.Cookies()
	r = r.Clone(r.Context())
	r.Header.Del("Cookie")

	for _, cookie := range cookies {
		if _, ok := restored[cookie.Name]; !ok {
			r.AddCookie(cookie)
		}
	}

	for name, value := range restored {
		r.AddCookie(&http.Cookie{Name: name, Value: value}) //nolint:gosec // A request cookie has no attributes.
	}

	return r
}

// loginCookieWriter adds the suffix to the login cookies of a response.
type loginCookieWriter struct {
	http.ResponseWriter

	suffix      string
	wroteHeader bool
}

// Unwrap lets [http.ResponseController] reach the original writer.
func (w *loginCookieWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *loginCookieWriter) WriteHeader(statusCode int) {
	w.renameCookies()
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *loginCookieWriter) Write(data []byte) (int, error) {
	w.renameCookies()

	return w.ResponseWriter.Write(data) //nolint:wrapcheck // The writer must behave like the original one.
}

func (w *loginCookieWriter) renameCookies() {
	if w.wroteHeader {
		return
	}

	w.wroteHeader = true

	cookies := w.Header()["Set-Cookie"]
	for i, cookie := range cookies {
		for _, name := range loginCookies() {
			if value, ok := strings.CutPrefix(cookie, name+"="); ok {
				cookies[i] = name + w.suffix + "=" + value
			}
		}
	}
}
