// SPDX-License-Identifier: Apache-2.0

package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDecodePut(t *testing.T) {
	type body struct {
		Name   string  `json:"name"`
		Active bool    `json:"active"`
		Parent *string `json:"parent"`
		Method string  `json:"method,omitempty"`
	}
	for _, tc := range []struct{ name, in, wantField string }{
		{"complete", `{"name":"a","active":false,"parent":"p","method":"otp"}`, ""},
		{"zero values and a null pointer are values", `{"name":"","active":false,"parent":null}`, ""},
		{"missing string", `{"active":true,"parent":null}`, "name"},
		{"missing bool", `{"name":"a","parent":null}`, "active"},
		{"null bool", `{"name":"a","active":null,"parent":null}`, "active"},
		{"missing pointer", `{"name":"a","active":true}`, "parent"},
		{"null body", `null`, "name"},
		{"not json", `nope`, "-"},
		{"wrong type", `{"name":1,"active":true,"parent":null}`, "-"},
		{"empty", ``, "-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			var v body
			ok := DecodePut(rec, httptest.NewRequest(http.MethodPut, "/", strings.NewReader(tc.in)), &v)
			got := rec.Body.String()
			switch tc.wantField {
			case "":
				if !ok || got != "" {
					t.Fatalf("ok = %v, body = %s; want accepted", ok, got)
				}
			case "-":
				if ok || rec.Code != http.StatusBadRequest || !strings.Contains(got, `"BAD_REQUEST"`) {
					t.Fatalf("ok = %v, status = %d, body = %s; want 400 BAD_REQUEST", ok, rec.Code, got)
				}
			default:
				if ok || rec.Code != http.StatusBadRequest || !strings.Contains(got, `"VALIDATION_ERROR"`) || !strings.Contains(got, `"field":"`+tc.wantField+`"`) {
					t.Fatalf("ok = %v, status = %d, body = %s; want 400 VALIDATION_ERROR naming %s", ok, rec.Code, got, tc.wantField)
				}
			}
		})
	}
}
