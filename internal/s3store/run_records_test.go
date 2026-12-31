package s3store_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

type recordingRunRecordS3 struct {
	fake          *sliceFakeS3
	mu            sync.Mutex
	getCounts     map[string]int
	active        int
	maxActive     int
	delay         func(key string)
	fail          map[string]bool
	failTransient map[string]int
}

func newRecordingRunRecordS3(t *testing.T, fake *sliceFakeS3) (*recordingRunRecordS3, *httptest.Server) {
	t.Helper()
	recorder := &recordingRunRecordS3{fake: fake, getCounts: map[string]int{}}
	server := httptest.NewServer(recorder)
	t.Cleanup(server.Close)
	return recorder, server
}

func (r *recordingRunRecordS3) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	key := strings.TrimPrefix(request.URL.Path, "/bucket/")
	if request.Method != http.MethodGet || request.URL.Query().Get("list-type") != "" {
		r.fake.ServeHTTP(writer, request)
		return
	}
	r.mu.Lock()
	r.getCounts[key]++
	r.active++
	if r.active > r.maxActive {
		r.maxActive = r.active
	}
	delay := r.delay
	fail := r.fail[key]
	transient := false
	if r.failTransient != nil && r.failTransient[key] > 0 {
		r.failTransient[key]--
		transient = true
	}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.active--
		r.mu.Unlock()
	}()
	if delay != nil {
		delay(key)
	}
	if fail || transient {
		writeSliceS3Error(writer, http.StatusInternalServerError, "InternalError")
		return
	}
	r.fake.ServeHTTP(writer, request)
}

func (r *recordingRunRecordS3) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.getCounts = map[string]int{}
	r.maxActive = 0
}

func (r *recordingRunRecordS3) counts() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	copied := make(map[string]int, len(r.getCounts))
	for key, count := range r.getCounts {
		copied[key] = count
	}
	return copied
}

func (r *recordingRunRecordS3) peakActive() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.maxActive
}

func runRecordTestID(index int) string {
	started := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(index) * time.Minute)
	return started.Format("20060102T150405Z") + fmt.Sprintf("-%06x", index)
}

func TestListRunRecordsParallelDeterministicAndBounded(t *testing.T) {
	t.Parallel()
	fake, _ := newSliceFakeServer(t)
	recorder, server := newRecordingRunRecordS3(t, fake)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	const runCount = 40
	runIDs := make([]string, 0, runCount)
	for index := range runCount {
		runID := runRecordTestID(index)
		runIDs = append(runIDs, runID)
		if _, err := s3store.SaveRunRecord(ctx, store, privateKey, record(runID, s3store.RunStatusCommitted, "db")); err != nil {
			t.Fatal(err)
		}
	}
	recorder.delay = func(key string) {
		for index, runID := range runIDs {
			if strings.HasSuffix(key, s3store.RunKey(runID)) {
				time.Sleep(time.Duration((runCount-index)%7+1) * time.Millisecond)
				return
			}
		}
	}
	var baseline []s3store.RecordEntry
	for attempt := range 3 {
		recorder.reset()
		entries, err := s3store.ListRunRecords(ctx, store, publicKey)
		if err != nil {
			t.Fatalf("ListRunRecords attempt %d: %v", attempt, err)
		}
		if len(entries) != runCount {
			t.Fatalf("entries = %d, want %d", len(entries), runCount)
		}
		for index, entry := range entries {
			wantID := runIDs[runCount-1-index]
			if entry.RunID != wantID || !entry.Valid || !entry.Eligible() {
				t.Fatalf("entry %d = %+v, want newest-first %s", index, entry, wantID)
			}
		}
		if attempt == 0 {
			baseline = entries
		} else if !reflect.DeepEqual(entries, baseline) {
			t.Fatalf("attempt %d produced nondeterministic entries", attempt)
		}
		if peak := recorder.peakActive(); peak < 2 || peak > 16 {
			t.Fatalf("peak concurrent GETs = %d, want within [2,16]", peak)
		}
		counts := recorder.counts()
		if len(counts) != runCount {
			t.Fatalf("GET keys = %d, want %d", len(counts), runCount)
		}
		for _, runID := range runIDs {
			if counts["p/e/"+s3store.RunKey(runID)] != 1 {
				t.Fatalf("run %s GET count = %d, want 1", runID, counts["p/e/"+s3store.RunKey(runID)])
			}
		}
	}
}

func TestListRunRecordsWithOptionsSkipsTombstonedBodies(t *testing.T) {
	t.Parallel()
	fake, _ := newSliceFakeServer(t)
	recorder, server := newRecordingRunRecordS3(t, fake)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	runIDs := make([]string, 5)
	for index := range runIDs {
		runIDs[index] = runRecordTestID(index)
		if _, err := s3store.SaveRunRecord(ctx, store, privateKey, record(runIDs[index], s3store.RunStatusCommitted, "db")); err != nil {
			t.Fatal(err)
		}
	}
	for _, index := range []int{0, 2} {
		entry, err := s3store.LoadRunRecord(ctx, store, publicKey, runIDs[index])
		if err != nil {
			t.Fatal(err)
		}
		if err := s3store.TombstoneRunRecord(ctx, store, privateKey, *entry, "actor", time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.Put(ctx, s3store.TombstoneKey(runIDs[4]), []byte("{corrupt"), "application/json"); err != nil {
		t.Fatal(err)
	}
	recorder.reset()
	all, err := s3store.ListRunRecords(ctx, store, publicKey)
	if err != nil {
		t.Fatalf("ListRunRecords: %v", err)
	}
	if len(all) != len(runIDs) {
		t.Fatalf("all entries = %d, want %d", len(all), len(runIDs))
	}
	byID := map[string]s3store.RecordEntry{}
	for _, entry := range all {
		byID[entry.RunID] = entry
	}
	for _, index := range []int{0, 2} {
		if entry := byID[runIDs[index]]; !entry.Valid || entry.Record.TombstonedAt == "" || entry.Eligible() {
			t.Fatalf("valid tombstoned entry %d = %+v", index, entry)
		}
	}
	if entry := byID[runIDs[4]]; entry.Valid || !strings.Contains(entry.Error, "tombstone") {
		t.Fatalf("corrupt tombstone entry = %+v", entry)
	}
	for _, index := range []int{1, 3} {
		if entry := byID[runIDs[index]]; !entry.Valid || !entry.Eligible() {
			t.Fatalf("eligible entry %d = %+v", index, entry)
		}
	}
	recorder.reset()
	eligibleOnly, err := s3store.ListRunRecordsWithOptions(ctx, store, publicKey, nil, nil, s3store.ListRunRecordsOptions{SkipTombstonedBodies: true})
	if err != nil {
		t.Fatalf("ListRunRecordsWithOptions: %v", err)
	}
	if len(eligibleOnly) != 2 {
		t.Fatalf("skip tombstoned entries = %d, want 2", len(eligibleOnly))
	}
	for _, entry := range eligibleOnly {
		if !entry.Valid || !entry.Eligible() {
			t.Fatalf("skip tombstoned returned ineligible entry: %+v", entry)
		}
		if entry.RunID == runIDs[0] || entry.RunID == runIDs[2] || entry.RunID == runIDs[4] {
			t.Fatalf("skip tombstoned returned tombstoned run %s", entry.RunID)
		}
	}
	counts := recorder.counts()
	for _, index := range []int{0, 2, 4} {
		if counts["p/e/"+s3store.RunKey(runIDs[index])] != 0 {
			t.Fatalf("tombstoned run %d body fetched %d times, want 0", index, counts["p/e/"+s3store.RunKey(runIDs[index])])
		}
	}
	for _, index := range []int{1, 3} {
		if counts["p/e/"+s3store.RunKey(runIDs[index])] != 1 {
			t.Fatalf("eligible run %d body GET count = %d, want 1", index, counts["p/e/"+s3store.RunKey(runIDs[index])])
		}
	}
}

func TestListRunRecordsRecordsPersistentReadErrorsAsInvalidEntries(t *testing.T) {
	t.Parallel()
	fake, _ := newSliceFakeServer(t)
	recorder, server := newRecordingRunRecordS3(t, fake)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	runIDs := make([]string, 3)
	for index := range runIDs {
		runIDs[index] = runRecordTestID(index)
		if _, err := s3store.SaveRunRecord(ctx, store, privateKey, record(runIDs[index], s3store.RunStatusCommitted, "db")); err != nil {
			t.Fatal(err)
		}
	}
	recorder.fail = map[string]bool{
		"p/e/" + s3store.RunKey(runIDs[0]): true,
		"p/e/" + s3store.RunKey(runIDs[2]): true,
	}
	var baseline []s3store.RecordEntry
	for attempt := range 2 {
		recorder.reset()
		entries, err := s3store.ListRunRecords(ctx, store, publicKey)
		if err != nil {
			t.Fatalf("ListRunRecords attempt %d: %v", attempt, err)
		}
		if len(entries) != len(runIDs) {
			t.Fatalf("entries = %d, want %d", len(entries), len(runIDs))
		}
		byID := map[string]s3store.RecordEntry{}
		for _, entry := range entries {
			byID[entry.RunID] = entry
		}
		for _, index := range []int{0, 2} {
			entry := byID[runIDs[index]]
			wantError := "read run record " + s3store.RunKey(runIDs[index])
			if entry.Valid || !strings.HasPrefix(entry.Error, wantError) || entry.Eligible() {
				t.Fatalf("failing entry %d = %+v", index, entry)
			}
		}
		if entry := byID[runIDs[1]]; !entry.Valid || !entry.Eligible() {
			t.Fatalf("valid entry = %+v", entry)
		}
		selected, err := s3store.SelectRun(entries, "")
		if err != nil || selected.RunID != runIDs[1] {
			t.Fatalf("selected run = %+v err=%v, want %s", selected, err, runIDs[1])
		}
		if _, err := s3store.SelectRun(entries, runIDs[0]); err == nil || !strings.Contains(err.Error(), runIDs[0]) {
			t.Fatalf("explicit bad run error = %v", err)
		}
		if attempt == 0 {
			baseline = entries
		} else if !reflect.DeepEqual(entries, baseline) {
			t.Fatalf("entries changed across attempts")
		}
		counts := recorder.counts()
		for _, index := range []int{0, 2} {
			if got := counts["p/e/"+s3store.RunKey(runIDs[index])]; got != 3 {
				t.Fatalf("failing run %d GET count = %d, want 3 bounded attempts", index, got)
			}
		}
		if got := counts["p/e/"+s3store.RunKey(runIDs[1])]; got != 1 {
			t.Fatalf("valid run GET count = %d, want 1", got)
		}
	}
}

func TestListRunRecordsRetriesTransientReadErrorIndividually(t *testing.T) {
	t.Parallel()
	fake, _ := newSliceFakeServer(t)
	recorder, server := newRecordingRunRecordS3(t, fake)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	runIDs := []string{runRecordTestID(0), runRecordTestID(1)}
	for _, runID := range runIDs {
		if _, err := s3store.SaveRunRecord(ctx, store, privateKey, record(runID, s3store.RunStatusCommitted, "db")); err != nil {
			t.Fatal(err)
		}
	}
	recorder.failTransient = map[string]int{
		"p/e/" + s3store.RunKey(runIDs[0]): 2,
	}
	entries, err := s3store.ListRunRecords(ctx, store, publicKey)
	if err != nil {
		t.Fatalf("ListRunRecords: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	for _, entry := range entries {
		if !entry.Valid || !entry.Eligible() {
			t.Fatalf("entry after transient retry = %+v", entry)
		}
	}
	counts := recorder.counts()
	if got := counts["p/e/"+s3store.RunKey(runIDs[0])]; got != 3 {
		t.Fatalf("transient run GET count = %d, want 3", got)
	}
	if got := counts["p/e/"+s3store.RunKey(runIDs[1])]; got != 1 {
		t.Fatalf("healthy run GET count = %d, want 1", got)
	}
}

func TestListRunRecordsCorruptObjectDoesNotBlockValidRun(t *testing.T) {
	t.Parallel()
	fake, _ := newSliceFakeServer(t)
	_, server := newRecordingRunRecordS3(t, fake)
	store := newTestStore(t, server.URL)
	publicKey, privateKey := testKeys(t)
	ctx := context.Background()
	validID := runRecordTestID(0)
	corruptID := runRecordTestID(1)
	if _, err := s3store.SaveRunRecord(ctx, store, privateKey, record(validID, s3store.RunStatusCommitted, "db")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Put(ctx, s3store.RunKey(corruptID), []byte("{corrupt"), "application/json"); err != nil {
		t.Fatal(err)
	}
	entries, err := s3store.ListRunRecords(ctx, store, publicKey)
	if err != nil {
		t.Fatalf("ListRunRecords: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(entries))
	}
	byID := map[string]s3store.RecordEntry{}
	for _, entry := range entries {
		byID[entry.RunID] = entry
	}
	if corrupt := byID[corruptID]; corrupt.Valid || corrupt.Error == "" || corrupt.Eligible() {
		t.Fatalf("corrupt entry = %+v", corrupt)
	}
	if valid := byID[validID]; !valid.Valid || !valid.Eligible() {
		t.Fatalf("valid entry = %+v", valid)
	}
	selected, err := s3store.SelectRun(entries, "")
	if err != nil || selected.RunID != validID {
		t.Fatalf("selected run = %+v err=%v", selected, err)
	}
	if _, err := s3store.SelectRun(entries, corruptID); err == nil || !strings.Contains(err.Error(), corruptID) {
		t.Fatalf("explicit corrupt run error = %v", err)
	}
	loaded, err := s3store.LoadRunRecordWithHistorical(ctx, store, publicKey, nil, nil, corruptID)
	if err != nil {
		t.Fatalf("LoadRunRecordWithHistorical corrupt: %v", err)
	}
	if loaded.Valid || loaded.Error == "" {
		t.Fatalf("loaded corrupt entry = %+v", loaded)
	}
}
