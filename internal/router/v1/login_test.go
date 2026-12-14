package v1

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/traPtitech/portal-oidc/internal/usecase"
)

func TestAuthSecretLogin(t *testing.T) {
	raw, err := os.ReadFile("../../../web/test/vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		TrapID, Password, Secret, Hash string
		Policy                         json.RawMessage
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}

	router, accounts := identityHandler()
	users := usecase.NewUserUseCase(accounts)
	h := NewHandler(nil, nil, nil, users, OAuthConfig{Issuer: "http://localhost", SessionSecret: []byte("01234567890123456789012345678901")})
	router.GET("/login", h.GetLogin)
	router.POST("/login", h.PostLogin)

	a := provisionFixture()
	a.TrapId = vector.TrapID
	a.AuthSecret = vector.Secret
	body := mustIdentityJSON(t, a)
	if got := identityRequest(router, "POST", "/internal/users/provision", "test-internal-token", body); got != http.StatusCreated {
		t.Fatalf("provision status = %d, want 201", got)
	}
	t.Cleanup(func() {
		if got := identityRequest(router, "DELETE", "/internal/users/"+a.UserId.String(), "test-internal-token", nil); got != http.StatusNoContent {
			t.Errorf("delete status = %d, want 204", got)
		}
	})

	want := mustIdentityJSON(t, map[string]any{
		"alg":    "pbkdf2-sha256-verifier-v1",
		"params": vector.Policy,
		"hash":   vector.Hash,
	})
	const query = "SELECT auth_verifier = $2::jsonb FROM identity_accounts WHERE user_id = $1"
	var matches bool
	if err := testDB.QueryRowContext(t.Context(), query, a.UserId, want).Scan(&matches); err != nil {
		t.Fatal(err)
	}
	if !matches {
		t.Fatal("stored verifier does not match the login test vector")
	}

	secret := vector.Secret
	for _, bad := range []string{vector.Hash, vector.Password, secret + "="} {
		if _, e := users.Authenticate(t.Context(), a.TrapId, bad); !errors.Is(e, usecase.ErrInvalidPassword) {
			t.Fatal("accepted wrong secret", e)
		}
	}
	for _, badID := range []string{a.Email, strings.ToLower(a.TrapId), "missing", ""} {
		if _, err := users.Authenticate(t.Context(), badID, secret); !errors.Is(err, usecase.ErrInvalidPassword) {
			t.Fatalf("accepted identifier %q: %v", badID, err)
		}
	}
	user, e := users.Authenticate(t.Context(), a.TrapId, secret)
	if e != nil || user.EmailVerified || user.ID != a.UserId {
		t.Fatal("unverified login failed", e)
	}
	page := httptest.NewRecorder()
	router.ServeHTTP(page, httptest.NewRequestWithContext(t.Context(), "GET", "/login?return_url=%2Foauth2%2Fauthorize", nil))
	match := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if len(match) != 2 {
		t.Fatal("missing CSRF")
	}
	post := func(csrf, credential string) *httptest.ResponseRecorder {
		form := url.Values{"trapId": {a.TrapId}, "auth_secret": {credential}, "csrf_token": {csrf}, "return_url": {"//attacker.test"}}
		req := httptest.NewRequestWithContext(t.Context(), "POST", "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, cookie := range page.Result().Cookies() {
			req.AddCookie(cookie)
		}
		out := httptest.NewRecorder()
		router.ServeHTTP(out, req)
		return out
	}
	if out := post("bad", secret); out.Code != 403 {
		t.Fatal(out.Code)
	}
	if out := post(match[1], vector.Hash); out.Code != 401 {
		t.Fatal(out.Code)
	}
	out := post(match[1], secret)
	if out.Code != 302 || out.Header().Get("Location") != "/" {
		t.Fatal(out.Code)
	}
	if _, e := testDB.ExecContext(t.Context(), "UPDATE identity_accounts SET email=$1 WHERE user_id=$2", "changed-"+a.Email, a.UserId); e != nil {
		t.Fatal(e)
	}
	if _, e := users.Authenticate(t.Context(), a.TrapId, secret); e != nil {
		t.Fatalf("email change affected credentials: %v", e)
	}
	if _, e := testDB.ExecContext(t.Context(), "UPDATE identity_accounts SET expires_at=$1 WHERE user_id=$2", time.Now().Add(-time.Hour), a.UserId); e != nil {
		t.Fatal(e)
	}
	if _, e := users.Authenticate(t.Context(), a.TrapId, secret); !errors.Is(e, usecase.ErrUserNotActive) {
		t.Fatal(e)
	}
}
