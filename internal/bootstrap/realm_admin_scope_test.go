// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// TestReconcileAdminAPIScope covers both sides of the Keycloak 26.8 change: releases that have
// the kc-admin-api scope get it on the identity service client, earlier ones are left alone.
func TestReconcileAdminAPIScope(t *testing.T) {
	adminScope := kcClientScopeRep{ID: "scope-id", Name: adminAPIScopeName}
	other := kcClientScopeRep{ID: "other-id", Name: "profile"}
	cases := []struct {
		name        string
		realmScopes []kcClientScopeRep
		assigned    []kcClientScopeRep
		noClient    bool
		failPath    string // the request ending in this path answers 500
		wantPut     bool
		wantDetail  string
		wantErr     string
	}{
		{name: "before 26.8: no such scope, no write", realmScopes: []kcClientScopeRep{other}, wantDetail: "not needed"},
		{name: "26.8: scope missing on the client, added", realmScopes: []kcClientScopeRep{other, adminScope}, assigned: []kcClientScopeRep{other}, wantPut: true, wantDetail: "applied"},
		{name: "26.8: already assigned, no write", realmScopes: []kcClientScopeRep{adminScope}, assigned: []kcClientScopeRep{other, adminScope}, wantDetail: "converged"},
		{name: "identity client absent", realmScopes: []kcClientScopeRep{adminScope}, noClient: true, wantErr: "not found"},
		{name: "scope list fails", failPath: "/client-scopes", wantErr: "list client scopes"},
		{name: "client lookup fails", realmScopes: []kcClientScopeRep{adminScope}, failPath: "/clients", wantErr: "find client"},
		{name: "assigned list fails", realmScopes: []kcClientScopeRep{adminScope}, failPath: "/default-client-scopes", wantErr: "list default scopes"},
		{name: "assignment fails", realmScopes: []kcClientScopeRep{adminScope}, failPath: "/default-client-scopes/scope-id", wantPut: true, wantErr: "add to"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			put := false
			kc := fakeKCFor(t, "kiban", func(w http.ResponseWriter, r *http.Request) {
				path := strings.TrimPrefix(r.URL.Path, "/admin/realms/kiban")
				put = put || r.Method == http.MethodPut
				if tc.failPath != "" && strings.HasSuffix(path, tc.failPath) {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				switch r.Method + " " + path {
				case "GET /client-scopes":
					writeJSON(w, tc.realmScopes)
				case "GET /clients":
					if tc.noClient {
						writeJSON(w, []kcClientRep{})
						return
					}
					writeJSON(w, []kcClientRep{{ID: "svc-id", ClientID: identityServiceClientID}})
				case "GET /clients/svc-id/default-client-scopes":
					writeJSON(w, tc.assigned)
				case "PUT /clients/svc-id/default-client-scopes/scope-id":
					w.WriteHeader(http.StatusNoContent)
				default:
					t.Errorf("unexpected %s %s", r.Method, r.URL)
				}
			})
			detail, changed, err := reconcileAdminAPIScope(context.Background(), kc)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.Contains(detail, tc.wantDetail) {
				t.Errorf("detail = %q, want it to contain %q", detail, tc.wantDetail)
			}
			if put != tc.wantPut {
				t.Errorf("wrote = %v, want %v", put, tc.wantPut)
			}
			if changed != (tc.wantPut && tc.wantErr == "") {
				t.Errorf("changed = %v", changed)
			}
		})
	}
}
