package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestThePolicyAllowsNothingFromOutside(t *testing.T) {
	w := httptest.NewRecorder()
	securityHeaders(http.NotFoundHandler()).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	policy := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(policy, "default-src 'self'") || !strings.Contains(policy, "font-src 'self';") {
		t.Errorf("the policy is %q", policy)
	}
	if strings.Contains(policy, "//") || strings.Contains(policy, "*") || strings.Contains(policy, "http") {
		t.Errorf("the policy allows an outside address: %q", policy)
	}
}
