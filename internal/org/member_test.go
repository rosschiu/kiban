// SPDX-License-Identifier: Apache-2.0

package org

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/rosschiu/kiban/internal/audit"
)

// TestMember_CRUD proves basic member CRUD plus the directory read's identity join staying nil
// for an unlinked member.
func TestMember_CRUD(t *testing.T) {
	admin := adminPool(t)
	resetOrgFixtures(t, admin)
	store := newTestStore(t)
	ctx := context.Background()

	company := mustCreateCompany(t, store, "MEM1")
	member := mustCreateMember(t, store, company.ID, "M100")
	if member.UserID != nil {
		t.Fatalf("new member should have no user link, got %v", member.UserID)
	}

	got, err := store.GetMember(ctx, member.ID)
	if err != nil {
		t.Fatalf("get member: %v", err)
	}
	if got.Code != "M100" || got.UserKcSub != "" {
		t.Fatalf("unexpected member: %+v", got)
	}

	updated, err := store.UpdateMember(ctx, "tester", member.ID, "New Name", "new@example.com", false, nil)
	if err != nil {
		t.Fatalf("update member: %v", err)
	}
	if updated.DisplayName != "New Name" || updated.Email != "new@example.com" || updated.IsActive {
		t.Fatalf("update not applied: %+v", updated)
	}

	members, total, err := store.ListMembers(ctx, company.ID, 1, 25)
	if err != nil {
		t.Fatalf("list members: %v", err)
	}
	if total != 1 || len(members) != 1 {
		t.Fatalf("expected 1 member, got total=%d len=%d", total, len(members))
	}
}

// TestMember_LinkUser_FakedHTTP proves link/unlink go through the IdentityStateChecker HTTP
// seam (faked here with httptest), never trusting the kcSub input
// directly, and that a linked member's directory read carries the joined identity fields.
func TestMember_LinkUser_FakedHTTP(t *testing.T) {
	admin := adminPool(t)
	resetOrgFixtures(t, admin)
	store := newTestStore(t)
	ctx := context.Background()

	company := mustCreateCompany(t, store, "MEM2")
	member := mustCreateMember(t, store, company.ID, "M200")
	mustCreateIdentityUser(t, admin, "kc-sub-link")

	fakeIdentity := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/internal/identity/users/kc-sub-link/state" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"lifecycle": "active", "kcEnabled": "true"}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": "NOT_FOUND", "message": "not found"}})
	}))
	defer fakeIdentity.Close()

	checker := NewIdentityClient(fakeIdentity.Client(), fakeIdentity.URL)

	linked, err := store.LinkUser(ctx, "tester", checker, member.ID, "kc-sub-link")
	if err != nil {
		t.Fatalf("link user: %v", err)
	}
	if linked.UserID == nil {
		t.Fatal("expected member to be linked")
	}
	if linked.UserKcSub != "kc-sub-link" {
		t.Fatalf("expected directory read to carry the joined identity field, got %+v", linked)
	}

	// Linking a kcSub identity doesn't confirm (never trusting the input) is rejected.
	_, err = store.LinkUser(ctx, "tester", checker, member.ID, "kc-sub-ghost")
	if !errors.Is(err, ErrUserNotConfirmed) {
		t.Fatalf("expected ErrUserNotConfirmed for an unconfirmed kcSub, got %v", err)
	}

	unlinked, err := store.UnlinkUser(ctx, "tester", member.ID)
	if err != nil {
		t.Fatalf("unlink user: %v", err)
	}
	if unlinked.UserID != nil {
		t.Fatalf("expected member to be unlinked, got %v", unlinked.UserID)
	}
}

// mappedUsers lists the subjects of a member's mapped_user tuples: who holds what is granted to
// the member.
func mappedUsers(t *testing.T, pool *pgxpool.Pool, memberID uuid.UUID) []string {
	t.Helper()
	rows, err := pool.Query(context.Background(), `
		SELECT subject_id FROM authz.tuple
		WHERE object_type = 'member' AND object_id = $1 AND relation = 'mapped_user' ORDER BY subject_id`, memberID.String())
	if err != nil {
		t.Fatalf("read mapped_user tuples: %v", err)
	}
	subs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("read mapped_user tuples: %v", err)
	}
	return subs
}

// TestMember_LinkUser_AlreadyLinked: a member linked to one user is refused for another and
// keeps the first link and its tuple; the same user again succeeds; after an unlink the other
// user links and is the only one holding the member's tuple.
func TestMember_LinkUser_AlreadyLinked(t *testing.T) {
	admin := adminPool(t)
	resetOrgFixtures(t, admin)
	store := newTestStore(t)
	ctx := context.Background()

	company := mustCreateCompany(t, store, "MEMRL")
	member := mustCreateMember(t, store, company.ID, "MRL-M")
	mustCreateIdentityUser(t, admin, "rl-first")
	mustCreateIdentityUser(t, admin, "rl-second")
	checker := &fakeIdentityChecker{exists: map[string]bool{"rl-first": true, "rl-second": true}}

	first, err := store.LinkUser(ctx, "tester", checker, member.ID, "rl-first")
	if err != nil {
		t.Fatalf("first link: %v", err)
	}
	if _, err := store.LinkUser(ctx, "tester", checker, member.ID, "rl-second"); !errors.Is(err, ErrMemberAlreadyLinked) {
		t.Fatalf("link to another user = %v, want ErrMemberAlreadyLinked", err)
	}
	if got, err := store.GetMember(ctx, member.ID); err != nil || got.UserID == nil || *got.UserID != *first.UserID {
		t.Fatalf("member after the refused link = %+v, %v; want still the first user", got, err)
	}
	if got := mappedUsers(t, admin, member.ID); !slices.Equal(got, []string{"rl-first"}) {
		t.Fatalf("mapped_user after the refused link = %v, want [rl-first]", got)
	}
	if _, err := store.LinkUser(ctx, "tester", checker, member.ID, "rl-first"); err != nil {
		t.Fatalf("link the same user again: %v", err)
	}
	if _, err := store.UnlinkUser(ctx, "tester", member.ID); err != nil {
		t.Fatalf("unlink: %v", err)
	}
	if _, err := store.LinkUser(ctx, "tester", checker, member.ID, "rl-second"); err != nil {
		t.Fatalf("link after unlink: %v", err)
	}
	if got := mappedUsers(t, admin, member.ID); !slices.Equal(got, []string{"rl-second"}) {
		t.Fatalf("mapped_user after unlink and link = %v, want [rl-second]", got)
	}
}

// TestMember_LinkUser_ConcurrentLinks: two administrators link different users to one unlinked
// member at once; exactly one wins and only that user holds the member's tuple.
func TestMember_LinkUser_ConcurrentLinks(t *testing.T) {
	admin := adminPool(t)
	resetOrgFixtures(t, admin)
	store := newTestStore(t)
	ctx := context.Background()

	company := mustCreateCompany(t, store, "MEMRC")
	subs := []string{"rc-first", "rc-second"}
	checker := &fakeIdentityChecker{exists: map[string]bool{"rc-first": true, "rc-second": true}}
	for _, sub := range subs {
		mustCreateIdentityUser(t, admin, sub)
	}
	for round := range 10 {
		member := mustCreateMember(t, store, company.ID, fmt.Sprintf("MRC-%d", round))
		errs := make([]error, len(subs))
		var wg sync.WaitGroup
		for i, sub := range subs {
			wg.Go(func() { _, errs[i] = store.LinkUser(ctx, "tester", checker, member.ID, sub) })
		}
		wg.Wait()
		winner := slices.Index(errs, nil)
		if winner < 0 || !errors.Is(errs[1-winner], ErrMemberAlreadyLinked) {
			t.Fatalf("round %d: errors = %v, want one success and one ErrMemberAlreadyLinked", round, errs)
		}
		if got := mappedUsers(t, admin, member.ID); !slices.Equal(got, []string{subs[winner]}) {
			t.Fatalf("round %d: mapped_user = %v, want only %s", round, got, subs[winner])
		}
		if _, err := store.UnlinkUser(ctx, "tester", member.ID); err != nil {
			t.Fatalf("round %d: unlink: %v", round, err)
		}
	}
}

// TestMember_LinkUser_UnreachableIdentityFailsClosed proves an unreachable identity service
// never gets treated as "exists" — a transport error must reject the link, not silently allow
// it.
func TestMember_LinkUser_UnreachableIdentityFailsClosed(t *testing.T) {
	admin := adminPool(t)
	resetOrgFixtures(t, admin)
	store := newTestStore(t)
	ctx := context.Background()

	company := mustCreateCompany(t, store, "MEM3")
	member := mustCreateMember(t, store, company.ID, "M300")

	checker := NewIdentityClient(&http.Client{}, "http://127.0.0.1:1") // nothing listens here

	_, err := store.LinkUser(ctx, "tester", checker, member.ID, "kc-sub-unreachable")
	if !errors.Is(err, ErrUserNotConfirmed) {
		t.Fatalf("expected ErrUserNotConfirmed (fail-closed) when identity is unreachable, got %v", err)
	}
}

// TestMember_PIIAudit_FullFieldSet proves a member mutation audits the FULL
// before/after field set (not just the changed field), including email — the only PII field v1.
func TestMember_PIIAudit_FullFieldSet(t *testing.T) {
	admin := adminPool(t)
	resetOrgFixtures(t, admin)
	store := newTestStore(t)
	ctx := context.Background()

	company := mustCreateCompany(t, store, "MEM4")
	member, err := store.CreateMember(ctx, "actor-1", company.ID, "M400", "Original Name", "orig@example.com", true, false)
	if err != nil {
		t.Fatalf("create member: %v", err)
	}

	if _, err := store.UpdateMember(ctx, "actor-2", member.ID, "Changed Name", "changed@example.com", false, nil); err != nil {
		t.Fatalf("update member: %v", err)
	}

	var payload []byte
	err = admin.QueryRow(ctx, `
		SELECT payload FROM audit.org__events
		WHERE action = 'org.member.update' AND subject = $1
		ORDER BY id DESC LIMIT 1
	`, "member:"+member.ID.String()).Scan(&payload)
	if err != nil {
		t.Fatalf("query audit row: %v", err)
	}

	var body struct {
		Before map[string]any `json:"before"`
		After  map[string]any `json:"after"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		t.Fatalf("unmarshal audit payload: %v", err)
	}

	for _, field := range []string{"code", "displayName", "email", "userId", "isActive"} {
		if _, ok := body.Before[field]; !ok {
			t.Errorf("audit 'before' missing field %q: %v", field, body.Before)
		}
		if _, ok := body.After[field]; !ok {
			t.Errorf("audit 'after' missing field %q: %v", field, body.After)
		}
	}
	if body.Before["email"] != "orig@example.com" || body.After["email"] != "changed@example.com" {
		t.Fatalf("email not captured correctly: before=%v after=%v", body.Before["email"], body.After["email"])
	}
	if body.Before["displayName"] == body.After["displayName"] {
		t.Fatalf("displayName should differ between before/after: %v", body.Before)
	}
}

// TestMember_AuditAtomicWithMutation proves the audit row commits in the SAME transaction as
// the state change: a bogus audit table name (forcing Record to fail) must roll back
// the member mutation too.
func TestMember_AuditAtomicWithMutation(t *testing.T) {
	admin := adminPool(t)
	resetOrgFixtures(t, admin)
	pool := orgPool(t)
	ctx := context.Background()

	badWriter, err := audit.NewWriter("audit.org__nonexistent")
	if err != nil {
		t.Fatalf("build bad audit writer (name still matches the convention, table just doesn't exist): %v", err)
	}
	store := NewStore(pool, badWriter)

	// The fixture company must come from a WORKING store: CreateOrgUnit is
	// audit-atomic too, so the bad-writer store now (correctly) fails at this step as well —
	// the member mutation below is the one this test puts under the microscope.
	company := mustCreateCompany(t, newTestStore(t), "MEM5")
	_, err = store.CreateMember(ctx, "actor", company.ID, "M500", "Name", "e@example.com", true, false)
	if err == nil {
		t.Fatal("expected CreateMember to fail when the audit write fails")
	}

	var count int
	if err := admin.QueryRow(ctx, `SELECT count(*) FROM org.member WHERE company_id = $1`, company.ID).Scan(&count); err != nil {
		t.Fatalf("count members: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected the member insert to roll back when its audit write failed, found %d row(s)", count)
	}
}
