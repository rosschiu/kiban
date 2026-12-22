// SPDX-License-Identifier: Apache-2.0

package org

import (
	"encoding/json"
	"net/http"
	"testing"
)

// TestHTTP_Put_MissingField_400: every org PUT refuses a body without one of its fields, names
// the field, and writes nothing; in particular a rename cannot re-activate a member or a unit.
func TestHTTP_Put_MissingField_400(t *testing.T) {
	f := newAllowAllFixture(t, nil)
	store := f.svc.store
	company := mustCreateCompany(t, store, "PUT1")
	unit := mustCreateUnit(t, store, "business_unit", company.ID, "PUT1-BU")
	member := mustCreateMember(t, store, company.ID, "PUT1-M")
	position := mustCreatePosition(t, store, company.ID, company.ID, "PUT1-P")

	memberPath := "/internal/org/members/" + member.ID.String()
	unitPath := "/internal/org/units/" + unit.ID.String()
	positionBody := map[string]any{"title": "Renamed", "orgUnitId": company.ID.String()}
	for _, route := range []struct {
		path string
		body map[string]any
	}{
		{memberPath, map[string]any{"displayName": "Renamed", "email": "", "isActive": false, "isGuest": false}},
		{unitPath, map[string]any{"parentId": company.ID.String(), "code": "PUT1-BU", "name": "Renamed", "isActive": false}},
		{"/internal/org/positions/" + position.ID.String(), positionBody},
		{"/internal/org/admin/positions/" + position.ID.String(), positionBody},
	} {
		put := func(body map[string]any) (int, map[string]any) {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			rec := doJSON(t, f, http.MethodPut, route.path, string(raw))
			var env map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &env)
			return rec.Code, env
		}
		if code, env := put(route.body); code != http.StatusOK {
			t.Fatalf("PUT %s complete = %d %v, want 200", route.path, code, env)
		}
		for field := range route.body {
			partial := map[string]any{}
			for k, v := range route.body {
				if k != field {
					partial[k] = v
				}
			}
			code, env := put(partial)
			errObj, _ := env["error"].(map[string]any)
			details, _ := errObj["details"].(map[string]any)
			if code != http.StatusBadRequest || errObj["code"] != "VALIDATION_ERROR" || details["field"] != field {
				t.Errorf("PUT %s without %s = %d %v, want 400 VALIDATION_ERROR naming it", route.path, field, code, env)
			}
		}
	}

	if got, err := store.GetMember(t.Context(), member.ID); err != nil || got.IsActive {
		t.Errorf("member after the refused renames = %+v, %v; want still inactive", got, err)
	}
	if got, err := store.GetOrgUnit(t.Context(), unit.ID); err != nil || got.IsActive {
		t.Errorf("unit after the refused renames = %+v, %v; want still inactive", got, err)
	}
}
