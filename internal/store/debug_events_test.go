package store

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDebugRecordingWindowAndEvents(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if database.DebugActive("source", "s1") {
		t.Fatal("recording before anyone switched it on")
	}
	until := time.Now().Add(15 * time.Minute)
	if err = database.SetDebug(ctx, "", "source", "s1", &until, ""); err != nil {
		t.Fatal(err)
	}
	if !database.DebugActive("source", "s1") || database.DebugActive("source", "s2") || database.DebugActive("oidc", "") {
		t.Error("only the source that was switched on records")
	}
	got, err := database.DebugUntil(ctx, "source", "s1")
	if err != nil || got == nil || got.Before(time.Now()) {
		t.Fatalf("until: %v %v", got, err)
	}
	database.DebugRecord("source", "s1", "bind", "ok", "detail one")
	database.DebugRecord("source", "s2", "bind", "ok", "other source")
	database.DebugRecord("oidc", "", "token", "200 OK", "oidc detail")
	events, err := database.ListDebug(ctx, "source", "s1", 10)
	if err != nil || len(events) != 1 || events[0].Detail != "detail one" || events[0].Event != "bind" {
		t.Fatalf("events of s1: %v %v", events, err)
	}
	if all, _ := database.ListDebug(ctx, "source", "", 10); len(all) != 2 {
		t.Errorf("a category without a subject lists every subject: %d", len(all))
	}
	// at most four hours at a time
	tooLong := time.Now().Add(5 * time.Hour)
	if err = database.SetDebug(ctx, "", "source", "s1", &tooLong, ""); err == nil {
		t.Error("a window of five hours was accepted")
	}
	// a huge detail is cut
	database.DebugRecord("source", "s1", "big", "ok", strings.Repeat("x", 400*1024))
	if events, _ = database.ListDebug(ctx, "source", "s1", 10); len(events[0].Detail) > debugMaxDetail+20 {
		t.Errorf("detail of %d bytes kept", len(events[0].Detail))
	}
	// clearing one subject keeps the others
	if err = database.ClearDebug(ctx, "", "source", "s1", ""); err != nil {
		t.Fatal(err)
	}
	if left, _ := database.ListDebug(ctx, "source", "", 10); len(left) != 1 || left[0].Subject != "s2" {
		t.Errorf("after clearing s1: %v", left)
	}
	// stopping ends recording at once, even inside the cache window
	if err = database.SetDebug(ctx, "", "source", "s1", nil, ""); err != nil {
		t.Fatal(err)
	}
	if database.DebugActive("source", "s1") {
		t.Error("still recording after it was stopped")
	}
}

func TestDebugKeepsTheLatestEventsOnly(t *testing.T) {
	ctx := context.Background()
	database, err := openTest(t, ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if err = database.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < debugKeep+20; i++ {
		database.DebugRecord("oidc", "", "e", "ok", "d")
	}
	events, _ := database.ListDebug(ctx, "oidc", "", 5000)
	if len(events) != debugKeep {
		t.Errorf("%d events kept, want %d", len(events), debugKeep)
	}
}
