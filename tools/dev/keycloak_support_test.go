// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"regexp"
	"slices"
	"testing"
)

// TestKeycloakSupportList: the support table in docs/operating.md, the workflow matrix and the
// embedded release in the Dockerfile say the same thing, and pin-images sees every one of them.
func TestKeycloakSupportList(t *testing.T) {
	read := func(path string) string {
		b, err := os.ReadFile("../../" + path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	find := func(text, expr string) (out [][]string) {
		for _, m := range regexp.MustCompile(expr).FindAllStringSubmatch(text, -1) {
			out = append(out, m[1:])
		}
		return out
	}

	const image = `(quay\.io/keycloak/keycloak:(\d+\.\d+)\.\d+@sha256:[0-9a-f]{64})`
	embedded := find(read("infra/keycloak-build/Dockerfile"), `(?m)^ARG KEYCLOAK_IMAGE=`+image+`$`)
	matrix := find(read(".github/workflows/keycloak-support.yml"), `(?m)- release: "(\d+\.\d+)"\n +image: `+image+`$`)
	docs := find(read("docs/operating.md"), `(?m)^\| (\d+\.\d+) \| (.*) \|$`)

	if len(embedded) != 1 || len(matrix) == 0 || len(docs) == 0 {
		t.Fatalf("embedded=%v matrix=%v docs=%v, want one embedded release and two lists", embedded, matrix, docs)
	}
	var tested, listed []string
	for _, m := range matrix {
		if m[0] != m[2] {
			t.Errorf("matrix entry %s runs image %s", m[0], m[1])
		}
		tested = append(tested, m[0])
	}
	for _, d := range docs {
		listed = append(listed, d[0])
	}
	if !slices.Equal(tested, listed) {
		t.Errorf("workflow tests %v, docs/operating.md lists %v", tested, listed)
	}
	if matrix[0][1] != embedded[0][0] {
		t.Errorf("first matrix entry is %s, the embedded release is %s", matrix[0][1], embedded[0][0])
	}
	for _, line := range []string{"ARG KEYCLOAK_IMAGE=" + embedded[0][0], "            image: " + matrix[0][1]} {
		if m := imageRefLine.FindStringSubmatch(line); m == nil || m[2] != embedded[0][0] {
			t.Errorf("pin-images does not see %q", line)
		}
	}
}
