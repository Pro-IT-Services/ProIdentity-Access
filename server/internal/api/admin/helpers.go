package admin

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"

	"github.com/jmoiron/sqlx"
	"proidentity/internal/auth"
)

const maxRequestBodyBytes = 1 << 20

func claimsFrom(r *http.Request) *auth.Claims {
	c, _ := r.Context().Value(auth.ClaimsCtxKey).(*auth.Claims)
	return c
}

func jsonOK(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	if code >= http.StatusInternalServerError {
		log.Printf("admin api error %d: %s", code, msg)
		msg = "internal server error"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(nil, r.Body, maxRequestBodyBytes)
	return json.NewDecoder(r.Body).Decode(v)
}

// callerPerms returns the authenticated caller's permissions and whether the
// caller is a full admin (who holds every permission).
func callerPerms(db *sqlx.DB, r *http.Request) ([]auth.Perm, bool, error) {
	claims := claimsFrom(r)
	if claims == nil {
		return nil, false, fmt.Errorf("unauthenticated")
	}
	perms, err := auth.LoadUserPermissions(db, claims.UserID, claims.IsAdmin)
	return perms, claims.IsAdmin, err
}

// pageParams reads ?limit= and ?offset= for an admin list, with a cap so one
// request can't load an unbounded table.
func pageParams(r *http.Request) (limit, offset int) {
	limit, _ = strconv.Atoi(r.URL.Query().Get("limit"))
	offset, _ = strconv.Atoi(r.URL.Query().Get("offset"))
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// hasPerm reports whether perms contains p.
func hasPerm(perms []auth.Perm, p auth.Perm) bool {
	return auth.IsSubset([]auth.Perm{p}, perms)
}
