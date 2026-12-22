// SPDX-License-Identifier: Apache-2.0

package httpx

import (
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"

	"github.com/rosschiu/kiban/internal/errenv"
)

// DecodePut decodes a PUT body into the struct v points to. A PUT replaces the whole resource,
// so every json field of the struct must be present: a missing one is a 400 VALIDATION_ERROR
// naming the field, never a silent default. null counts as missing unless the field is a
// pointer; a field tagged omitempty is optional. On false the response has been written.
func DecodePut(w http.ResponseWriter, r *http.Request, v any) bool {
	raw, err := io.ReadAll(r.Body)
	var present map[string]json.RawMessage
	if err == nil {
		err = json.Unmarshal(raw, &present)
	}
	if err == nil {
		err = json.Unmarshal(raw, v)
	}
	if err != nil {
		errenv.WriteError(w, http.StatusBadRequest, errenv.APIError{Code: errenv.CodeBadRequest, Message: "invalid request body"})
		return false
	}
	t := reflect.TypeOf(v).Elem()
	for i := range t.NumField() {
		f := t.Field(i)
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if opts == "omitempty" {
			continue
		}
		value, ok := present[name]
		if !ok || (string(value) == "null" && f.Type.Kind() != reflect.Pointer) {
			errenv.WriteError(w, http.StatusBadRequest, errenv.APIError{
				Code: errenv.CodeValidationError, Message: name + " is required: a PUT replaces the whole resource",
				Details: map[string]string{"field": name},
			})
			return false
		}
	}
	return true
}
