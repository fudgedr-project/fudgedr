package drivers

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
	"sync"

	"github.com/fudgedr-project/fudgedr/internal/dockerx"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

type dumpPipelineResult struct {
	snapshotID    string
	sha256        string
	globalsSHA256 string
}

type byteCounter struct {
	writer io.Writer
	count  int64
}

func (c *byteCounter) Write(data []byte) (int, error) {
	written, err := c.writer.Write(data)
	c.count += int64(written)
	return written, err
}

// streamDumpToRestic runs a Docker exec producer and streams stdout into restic backup.
type dumpResticResult struct {
	id  string
	err error
}

type dumpDockerResult struct {
	result dockerx.Result
	err    error
}

func streamDumpToRestic(ctx context.Context, runtime Runtime, containerID string, argv []string, filename string, tags []string) (dumpPipelineResult, error) {
	return streamDumpToResticWithHook(ctx, runtime, containerID, argv, filename, tags, nil)
}

func streamDumpToResticWithHook(ctx context.Context, runtime Runtime, containerID string, argv []string, filename string, tags []string, onSnapshotReady func() error) (dumpPipelineResult, error) {
	pipelineCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	process, err := runtime.Docker.StartExec(pipelineCtx, containerID, argv, nil)
	if err != nil {
		return dumpPipelineResult{}, err
	}
	var watcher *snapshotOutputWatcher
	if onSnapshotReady != nil {
		watcher = &snapshotOutputWatcher{reader: process.Stdout, hook: onSnapshotReady, cancel: cancel}
		process.Stdout = watcher
	}
	hasher := sha256.New()
	counter := &byteCounter{writer: hasher}
	resticDone, dockerDone := startDumpPipeline(pipelineCtx, process, runtime.Restic, filename, tags, counter, cancel)
	resticResult, dockerResult, initiator := waitDumpPipeline(cancel, resticDone, dockerDone)
	if watcher != nil {
		if hookErr := watcher.hookErr(); hookErr != nil {
			return dumpPipelineResult{}, forgetFailedDumpSnapshot(ctx, runtime, resticResult.id, hookErr)
		}
	}
	if err := dumpPipelineFailure(ctx, runtime, resticResult, dockerResult, counter, initiator); err != nil {
		return dumpPipelineResult{}, err
	}
	return dumpPipelineResult{snapshotID: resticResult.id, sha256: hex.EncodeToString(hasher.Sum(nil))}, nil
}

var snapshotOutputMarkers = [][]byte{
	[]byte("-- Table structure"),
	[]byte("-- Temporary view structure"),
	[]byte("-- Final view structure"),
	[]byte("-- Dumping routines"),
	[]byte("-- Dumping events"),
	[]byte("CREATE TABLE"),
	[]byte("CREATE DEFINER"),
	[]byte("CREATE VIEW"),
	[]byte("CREATE ALGORITHM"),
	[]byte("INSERT INTO"),
	[]byte("DROP TABLE"),
}

var snapshotOutputWindowSize = func() int {
	limit := 0
	for _, marker := range snapshotOutputMarkers {
		if len(marker) > limit {
			limit = len(marker)
		}
	}
	return limit - 1
}()

type snapshotOutputWatcher struct {
	reader    io.ReadCloser
	hook      func() error
	cancel    context.CancelFunc
	window    []byte
	triggered bool
	mu        sync.Mutex
	err       error
}

func (w *snapshotOutputWatcher) Read(data []byte) (int, error) {
	n, err := w.reader.Read(data)
	if n > 0 {
		if hookErr := w.observe(data[:n]); hookErr != nil {
			return n, hookErr
		}
	}
	return n, err
}

func (w *snapshotOutputWatcher) Close() error {
	return w.reader.Close()
}

func (w *snapshotOutputWatcher) observe(data []byte) error {
	if w.triggered {
		return w.hookErr()
	}
	combined := make([]byte, 0, len(w.window)+len(data))
	combined = append(combined, w.window...)
	combined = append(combined, data...)
	if !containsSnapshotOutputMarker(combined) {
		w.window = snapshotOutputWindow(combined)
		return nil
	}
	w.triggered = true
	if hookErr := w.hook(); hookErr != nil {
		w.setHookErr(hookErr)
		if w.cancel != nil {
			w.cancel()
		}
		return hookErr
	}
	return nil
}

func (w *snapshotOutputWatcher) setHookErr(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.err = err
}

func (w *snapshotOutputWatcher) hookErr() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.err
}

func containsSnapshotOutputMarker(data []byte) bool {
	for _, marker := range snapshotOutputMarkers {
		if bytes.Contains(data, marker) {
			return true
		}
	}
	return false
}

func snapshotOutputWindow(data []byte) []byte {
	if len(data) <= snapshotOutputWindowSize {
		return append([]byte(nil), data...)
	}
	return append([]byte(nil), data[len(data)-snapshotOutputWindowSize:]...)
}

func startDumpPipeline(ctx context.Context, process *dockerx.ExecStream, restic *resticx.Client, filename string, tags []string, counter *byteCounter, cancel context.CancelFunc) (<-chan dumpResticResult, <-chan dumpDockerResult) {
	resticDone := make(chan dumpResticResult, 1)
	go func() {
		snapshotID, backupErr := restic.BackupStdinReader(ctx, filename, io.TeeReader(process.Stdout, counter), tags)
		// Close the reader when restic stops early so the exec copy goroutine and Wait cannot block.
		_ = process.Stdout.Close()
		resticDone <- dumpResticResult{id: snapshotID, err: backupErr}
	}()
	dockerDone := make(chan dumpDockerResult, 1)
	go func() {
		result, waitErr := process.Wait()
		dockerDone <- dumpDockerResult{result: result, err: waitErr}
	}()
	return resticDone, dockerDone
}

func waitDumpPipeline(cancel context.CancelFunc, resticDone <-chan dumpResticResult, dockerDone <-chan dumpDockerResult) (dumpResticResult, dumpDockerResult, string) {
	var resticResult dumpResticResult
	var dockerResult dumpDockerResult
	initiator := ""
	for resticDone != nil || dockerDone != nil {
		select {
		case resticResult = <-resticDone:
			resticDone = nil
			if resticResult.err != nil {
				if initiator == "" {
					initiator = "restic"
				}
				cancel()
			}
		case dockerResult = <-dockerDone:
			dockerDone = nil
			if dockerResult.err != nil || dockerResult.result.ExitCode != 0 {
				if initiator == "" {
					initiator = "docker"
				}
				cancel()
			}
		}
	}
	return resticResult, dockerResult, initiator
}

func dumpPipelineFailure(ctx context.Context, runtime Runtime, resticResult dumpResticResult, dockerResult dumpDockerResult, counter *byteCounter, initiator string) error {
	if resticResult.err != nil && initiator != "docker" {
		return forgetFailedDumpSnapshot(ctx, runtime, resticResult.id, fmt.Errorf("restic backup failed: %w", resticResult.err))
	}
	if dockerResult.err != nil || dockerResult.result.ExitCode != 0 {
		detail := ""
		if dockerResult.err != nil {
			detail = dockerResult.err.Error()
		} else {
			detail = dockerResult.result.Stderr
		}
		return forgetFailedDumpSnapshot(ctx, runtime, resticResult.id, fmt.Errorf("dump stream failed: %s", boundedRedactedOutput(detail)))
	}
	if resticResult.err != nil {
		return forgetFailedDumpSnapshot(ctx, runtime, resticResult.id, fmt.Errorf("restic backup failed: %w", resticResult.err))
	}
	if counter.count == 0 {
		return forgetFailedDumpSnapshot(ctx, runtime, resticResult.id, fmt.Errorf("dump stream produced no output"))
	}
	return nil
}

func forgetFailedDumpSnapshot(ctx context.Context, runtime Runtime, snapshotID string, primary error) error {
	return cleanupFailedSnapshot(ctx, runtime, snapshotID, primary)
}

// streamTarDumpToResticFile spools db.dump to a temp file then streams a tar.
func streamTarDumpToResticFile(ctx context.Context, runtime Runtime, containerID string, argv []string, globals []byte, filename string, tags []string) (dumpPipelineResult, error) {
	pipelineCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	process, err := runtime.Docker.StartExec(pipelineCtx, containerID, argv, nil)
	if err != nil {
		return dumpPipelineResult{}, err
	}
	stdout := process.Stdout
	processWaited := false
	defer func() {
		if !processWaited {
			_ = stdout.Close()
			cancel()
			_, _ = process.Wait()
		}
	}()
	runID := s3store.TagValue(tags, "run")
	spoolDir, err := SpoolDirFor(runtime, runID)
	if err != nil {
		return dumpPipelineResult{}, fmt.Errorf("create postgres spool directory: %w", err)
	}
	tempFile, err := os.CreateTemp(spoolDir, "fudge-pg-dump-*.dump")
	if err != nil {
		RemoveSpoolDir(spoolDir, runID != "")
		return dumpPipelineResult{}, err
	}
	tempPath := tempFile.Name()
	defer func() {
		_ = os.Remove(tempPath)
		RemoveSpoolDir(spoolDir, runID != "")
	}()
	hasher := sha256.New()
	copyDone := make(chan struct {
		written int64
		err     error
	}, 1)
	go func() {
		written, copyErr := io.Copy(io.MultiWriter(tempFile, hasher), stdout)
		closeErr := tempFile.Close()
		if copyErr == nil {
			copyErr = closeErr
		}
		if copyErr != nil {
			_ = stdout.Close()
			cancel()
		}
		copyDone <- struct {
			written int64
			err     error
		}{written: written, err: copyErr}
	}()
	dockerResult, dockerErr := process.Wait()
	processWaited = true
	copyResult := <-copyDone
	_ = stdout.Close()
	if dockerErr != nil || dockerResult.ExitCode != 0 || copyResult.err != nil {
		detail := ""
		if dockerErr != nil {
			detail = dockerErr.Error()
		} else if copyResult.err != nil {
			detail = copyResult.err.Error()
		} else {
			detail = dockerResult.Stderr
		}
		return dumpPipelineResult{}, fmt.Errorf("pg_dump failed: %s", boundedRedactedOutput(detail))
	}
	if copyResult.written == 0 {
		return dumpPipelineResult{}, fmt.Errorf("pg_dump produced no output")
	}
	snapshotID, err := backupTarFile(ctx, runtime, tempPath, globals, filename, tags)
	if err != nil {
		return dumpPipelineResult{}, err
	}
	globalsSum := sha256.Sum256(globals)
	return dumpPipelineResult{
		snapshotID:    snapshotID,
		sha256:        hex.EncodeToString(hasher.Sum(nil)),
		globalsSHA256: hex.EncodeToString(globalsSum[:]),
	}, nil
}

func backupTarFile(ctx context.Context, runtime Runtime, dumpPath string, globals []byte, filename string, tags []string) (string, error) {
	restic := runtime.Restic
	dumpFile, err := os.Open(dumpPath)
	if err != nil {
		return "", err
	}
	defer dumpFile.Close()
	info, err := dumpFile.Stat()
	if err != nil {
		return "", err
	}
	reader, writer := io.Pipe()
	resticDone := make(chan struct {
		id  string
		err error
	}, 1)
	go func() {
		snapshotID, backupErr := restic.BackupStdinReader(ctx, filename, reader, tags)
		if backupErr != nil {
			_ = reader.CloseWithError(backupErr)
		}
		resticDone <- struct {
			id  string
			err error
		}{id: snapshotID, err: backupErr}
	}()
	tarErrCh := make(chan error, 1)
	go func() {
		tarErrCh <- writeTarEntries(writer, dumpFile, info.Size(), globals)
	}()
	resticResult := <-resticDone
	tarErr := <-tarErrCh
	if tarErr != nil {
		return "", cleanupFailedSnapshot(ctx, runtime, resticResult.id, fmt.Errorf("write component tar: %w", tarErr))
	}
	if resticResult.err != nil {
		return "", cleanupFailedSnapshot(ctx, runtime, resticResult.id, fmt.Errorf("restic backup failed: %w", resticResult.err))
	}
	return resticResult.id, nil
}

func writeTarEntries(writer *io.PipeWriter, dump io.Reader, dumpSize int64, globals []byte) error {
	tarWriter := tar.NewWriter(writer)
	if err := tarWriter.WriteHeader(&tar.Header{Name: "db.dump", Mode: 0o600, Size: dumpSize}); err != nil {
		_ = writer.CloseWithError(err)
		return err
	}
	if _, err := io.Copy(tarWriter, dump); err != nil {
		_ = writer.CloseWithError(err)
		return err
	}
	if len(globals) > 0 {
		if err := tarWriter.WriteHeader(&tar.Header{Name: "globals.sql", Mode: 0o600, Size: int64(len(globals))}); err != nil {
			_ = writer.CloseWithError(err)
			return err
		}
		if _, err := tarWriter.Write(globals); err != nil {
			_ = writer.CloseWithError(err)
			return err
		}
	}
	if err := tarWriter.Close(); err != nil {
		_ = writer.CloseWithError(err)
		return err
	}
	return writer.Close()
}

var errRestoreStreamFinished = fmt.Errorf("docker exec finished")

// streamSnapshotToDocker pipes a restic dump into a Docker exec stdin, verifying the stream hash.
func streamSnapshotToDocker(ctx context.Context, restic *resticx.Client, snapshotID, path string, docker *dockerx.Client, containerID string, argv []string, expectedSHA string) error {
	if expectedSHA == "" {
		return fmt.Errorf("missing stream hash in verification manifest")
	}
	reader, writer := io.Pipe()
	hasher := sha256.New()
	dumpErrCh := make(chan error, 1)
	go func() {
		err := restic.DumpTo(ctx, snapshotID, path, true, io.MultiWriter(writer, hasher))
		_ = writer.CloseWithError(err)
		dumpErrCh <- err
	}()
	result, dockerErr := docker.ExecWithInput(ctx, containerID, argv, reader)
	_ = reader.CloseWithError(errRestoreStreamFinished)
	dumpErr := <-dumpErrCh
	streamFinished := dumpErr != nil && strings.Contains(dumpErr.Error(), errRestoreStreamFinished.Error())
	if (dockerErr != nil || result.ExitCode != 0) && (dumpErr == nil || streamFinished) {
		if dockerErr != nil {
			return dockerErr
		}
		return commandFailureError("restore stream failed", result.ExitCode, result.Stderr)
	}
	if dumpErr != nil {
		return fmt.Errorf("read snapshot dump: %w", dumpErr)
	}
	if dockerErr != nil {
		return dockerErr
	}
	if result.ExitCode != 0 {
		return commandFailureError("restore stream failed", result.ExitCode, result.Stderr)
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if actual != expectedSHA {
		return fmt.Errorf("snapshot dump hash mismatch: got %s, want %s", actual, expectedSHA)
	}
	return nil
}

// extractTarSnapshot streams a tar snapshot, hashing db.dump and returning globals.
func extractTarSnapshot(ctx context.Context, restic *resticx.Client, snapshotID, path string, spoolDirs ...string) (dumpPath string, dumpSHA string, globals []byte, cleanup func(), err error) {
	spoolDir := os.TempDir()
	if len(spoolDirs) > 0 && spoolDirs[0] != "" {
		spoolDir = spoolDirs[0]
	}
	reader, writer := io.Pipe()
	dumpErrCh := make(chan error, 1)
	go func() {
		dumpErr := restic.DumpTo(ctx, snapshotID, path, true, writer)
		if dumpErr != nil {
			_ = writer.CloseWithError(dumpErr)
		} else {
			_ = writer.Close()
		}
		dumpErrCh <- dumpErr
	}()
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		_ = reader.CloseWithError(err)
		_ = writer.CloseWithError(err)
		<-dumpErrCh
		return "", "", nil, nil, fmt.Errorf("create postgres restore spool directory %s: %w", spoolDir, err)
	}
	dumpTemp, dumpSHA, globals, extractErr := extractTarEntries(tar.NewReader(reader), spoolDir)
	if extractErr != nil {
		_ = reader.CloseWithError(extractErr)
	} else {
		_, _ = io.Copy(io.Discard, reader)
		_ = reader.Close()
	}
	dumpErr := <-dumpErrCh
	if extractErr != nil {
		closeTempDump(dumpTemp)
		if dumpErr != nil && extractErr.Error() == "snapshot tar is missing db.dump" {
			return "", "", nil, nil, fmt.Errorf("read snapshot tar: %w", dumpErr)
		}
		return "", "", nil, nil, extractErr
	}
	if dumpErr != nil {
		closeTempDump(dumpTemp)
		return "", "", nil, nil, fmt.Errorf("read snapshot tar: %w", dumpErr)
	}
	cleanup = func() { closeTempDump(dumpTemp) }
	return dumpTemp.Name(), dumpSHA, globals, cleanup, nil
}

type componentTarExtractor struct {
	dumpTemp *os.File
	globals  []byte
	seen     map[string]bool
	hasher   hash.Hash
	entries  int
	spoolDir string
}

func extractTarEntries(reader *tar.Reader, spoolDirs ...string) (*os.File, string, []byte, error) {
	spoolDir := os.TempDir()
	if len(spoolDirs) > 0 && spoolDirs[0] != "" {
		spoolDir = spoolDirs[0]
	}
	extractor := &componentTarExtractor{seen: map[string]bool{}, hasher: sha256.New(), spoolDir: spoolDir}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			closeTempDump(extractor.dumpTemp)
			return nil, "", nil, fmt.Errorf("parse snapshot tar: %w", err)
		}
		if err := extractor.handleEntry(reader, header); err != nil {
			closeTempDump(extractor.dumpTemp)
			return nil, "", nil, err
		}
	}
	if extractor.dumpTemp == nil {
		return nil, "", nil, fmt.Errorf("snapshot tar is missing db.dump")
	}
	return extractor.dumpTemp, hex.EncodeToString(extractor.hasher.Sum(nil)), extractor.globals, nil
}

func (e *componentTarExtractor) handleEntry(reader *tar.Reader, header *tar.Header) error {
	e.entries++
	if e.entries > maxComponentTarEntry {
		return fmt.Errorf("snapshot tar exceeds %d entries", maxComponentTarEntry)
	}
	if e.seen[header.Name] {
		return fmt.Errorf("duplicate tar entry %q", header.Name)
	}
	e.seen[header.Name] = true
	if header.Name != "db.dump" && header.Name != "globals.sql" {
		return fmt.Errorf("unexpected snapshot tar entry %q", header.Name)
	}
	if header.Typeflag != tar.TypeReg {
		return fmt.Errorf("snapshot tar entry %q must be a regular file", header.Name)
	}
	if header.Name == "db.dump" {
		return e.readDump(reader, header)
	}
	return e.readGlobals(reader, header)
}

func (e *componentTarExtractor) readDump(reader *tar.Reader, header *tar.Header) error {
	if header.Size < 0 {
		return fmt.Errorf("snapshot tar entry db.dump has invalid size")
	}
	file, err := copyTarDump(reader, e.hasher, e.spoolDir)
	if err != nil {
		return err
	}
	e.dumpTemp = file
	return nil
}

func (e *componentTarExtractor) readGlobals(reader *tar.Reader, header *tar.Header) error {
	if header.Size < 0 || header.Size > maxPostgresGlobals {
		return fmt.Errorf("snapshot tar entry globals.sql exceeds %d bytes", maxPostgresGlobals)
	}
	data, err := io.ReadAll(io.LimitReader(reader, maxPostgresGlobals+1))
	if err != nil {
		return err
	}
	if len(data) > maxPostgresGlobals {
		return fmt.Errorf("snapshot tar entry globals.sql exceeds %d bytes", maxPostgresGlobals)
	}
	e.globals = data
	return nil
}

func copyTarDump(reader io.Reader, hasher io.Writer, spoolDir string) (*os.File, error) {
	file, err := os.CreateTemp(spoolDir, "fudge-dbdump-*.dump")
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(io.MultiWriter(file, hasher), reader); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		_ = os.Remove(file.Name())
		return nil, err
	}
	return file, nil
}

func closeTempDump(file *os.File) {
	if file == nil {
		return
	}
	_ = file.Close()
	_ = os.Remove(file.Name())
}

// ForgetSnapshot removes a snapshot from the restic repository.
func ForgetSnapshot(ctx context.Context, runtime Runtime, snapshotID string) error {
	return forgetSnapshot(ctx, runtime, snapshotID)
}

func cleanupFailedSnapshot(ctx context.Context, runtime Runtime, snapshotID string, primary error) error {
	if snapshotID == "" {
		return primary
	}
	if runtime.RecordFailedSnapshot != nil {
		runtime.RecordFailedSnapshot(snapshotID)
		return primary
	}
	if forgetErr := forgetSnapshot(ctx, runtime, snapshotID); forgetErr != nil {
		return fmt.Errorf("%w (forget snapshot %s: %v)", primary, snapshotID, forgetErr)
	}
	return primary
}

func forgetSnapshot(ctx context.Context, runtime Runtime, snapshotID string) error {
	if runtime.VerifyLease != nil {
		if err := runtime.VerifyLease(ctx); err != nil {
			return fmt.Errorf("lease verification before forget: %w", err)
		}
	}
	if runtime.Restic == nil {
		return fmt.Errorf("restic client unavailable for forget %s", snapshotID)
	}
	result, err := runtime.Restic.Run(ctx, false, []string{"forget", snapshotID}, nil)
	if err != nil {
		return err
	}
	if result.ExitCode != 0 {
		return fmt.Errorf("restic forget %s failed: %s", snapshotID, boundedRedactedOutput(result.Stderr))
	}
	return nil
}
