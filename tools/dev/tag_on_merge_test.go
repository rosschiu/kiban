// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestTagOnMerge runs .github/scripts/tag-on-merge.sh with git and gh replaced by stubs that log
// each call. Dispatches fail while $D/fail-<workflow> holds a count above zero; a workflow has a
// run once $D/run-<workflow> exists.
func TestTagOnMerge(t *testing.T) {
	script, err := filepath.Abs("../../.github/scripts/tag-on-merge.sh")
	if err != nil {
		t.Fatal(err)
	}
	const (
		push    = "git push origin v9.9.9"
		release = "gh workflow run release.yml --ref v9.9.9 -f tag=v9.9.9 -f full=true"
		docs    = "gh workflow run docs.yml --ref v9.9.9"
	)
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  []string
		fails bool
	}{
		{"new tag", nil, []string{push, release, docs}, false},
		{"dispatch retried", map[string]string{"fail-release.yml": "2"}, []string{push, release, release, release, docs}, false},
		{"accepted despite the error", map[string]string{"fail-release.yml": "1", "accept": ""}, []string{push, release, docs}, false},
		{"re-run after a failed dispatch", map[string]string{"tag": ""}, []string{release, docs}, false},
		{"re-run with only the docs missing", map[string]string{"tag": "", "run-release.yml": ""}, []string{docs}, false},
		{"everything already ran", map[string]string{"tag": "", "run-release.yml": "", "run-docs.yml": ""}, nil, false},
		{"release refused for good, docs still start", map[string]string{"fail-release.yml": "9"}, []string{push, release, release, release, release, release, docs}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write := func(name, content string, mode os.FileMode) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			write("VERSION", "9.9.9\n", 0o600)
			write("git", `#!/bin/sh
case $1 in
ls-remote) [ -e "$D/tag" ] ;;
push) echo "git $*" >> "$D/log" ;;
esac
`, 0o700)
			write("gh", `#!/bin/sh
if [ "$1" = run ]; then
  [ -e "$D/run-$4" ] && echo 1 || echo 0
  exit 0
fi
echo "gh $*" >> "$D/log"
n=$(cat "$D/fail-$3" 2>/dev/null || echo 0)
if [ "$n" -gt 0 ]; then
  echo $((n - 1)) > "$D/fail-$3"
  [ -e "$D/accept" ] && : > "$D/run-$3"
  exit 1
fi
`, 0o700)
			for name, content := range tc.files {
				write(name, content, 0o600)
			}
			cmd := exec.Command(script)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "D="+dir, "PATH="+dir+":"+os.Getenv("PATH"), "GITHUB_SHA=abc", "RETRY_DELAY=0")
			out, err := cmd.CombinedOutput()
			if (err != nil) != tc.fails {
				t.Fatalf("exit = %v, want failure %v\n%s", err, tc.fails, out)
			}
			log, _ := os.ReadFile(filepath.Join(dir, "log"))
			if got, want := strings.TrimSpace(string(log)), strings.Join(tc.want, "\n"); got != want {
				t.Fatalf("calls:\n%s\nwant:\n%s\noutput:\n%s", got, want, out)
			}
		})
	}
}
