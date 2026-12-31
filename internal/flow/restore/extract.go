package restore

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/fudgedr-project/fudgedr/internal/config"
	"github.com/fudgedr-project/fudgedr/internal/drivers"
	"github.com/fudgedr-project/fudgedr/internal/flow/core"
	"github.com/fudgedr-project/fudgedr/internal/resticx"
	"github.com/fudgedr-project/fudgedr/internal/s3store"
)

// ExtractOptions controls a read-only single-component extraction.
type ExtractOptions struct {
	RunID     string
	Component string
	ToDir     string
}

// ExtractResult reports the extracted component and verified manifest.
type ExtractResult struct {
	RunID            string `json:"run_id"`
	Component        string `json:"component"`
	Type             string `json:"type"`
	Path             string `json:"path"`
	Bytes            int64  `json:"bytes"`
	ManifestVerified bool   `json:"manifest_verified"`
}

// RunExtractOperator extracts one component from a committed verified run into
// a new local directory without acquiring a lease or mutating any target.
func RunExtractOperator(ctx context.Context, rt *Runtime, opts ExtractOptions) (*ExtractResult, error) {
	if rt == nil || rt.Config == nil || rt.Store == nil {
		return nil, fmt.Errorf("operator runtime is unavailable")
	}
	if rt.Restic == nil {
		return nil, fmt.Errorf("restic client is unavailable; set RESTIC_PASSWORD and FUDGE_RESTIC_BIN")
	}
	if strings.TrimSpace(opts.Component) == "" {
		return nil, fmt.Errorf("%w: --component is required", config.ErrUsage)
	}
	if strings.TrimSpace(opts.ToDir) == "" {
		return nil, fmt.Errorf("%w: --to-dir is required", config.ErrUsage)
	}
	toDir := filepath.Clean(opts.ToDir)
	if !filepath.IsAbs(toDir) {
		return nil, fmt.Errorf("%w: --to-dir must be an absolute path", config.ErrUsage)
	}
	entries, err := s3store.ListRunRecordsWithHistorical(ctx, rt.Store, rt.PublicKey, rt.TrustedPublicKeys, rt.HistoricalKeys)
	if err != nil {
		return nil, err
	}
	selected, err := s3store.SelectRun(entries, opts.RunID)
	if err != nil {
		return nil, err
	}
	source, err := findExtractComponent(rt.Config, selected.Record, opts.Component)
	if err != nil {
		return nil, err
	}
	if err := s3store.ValidateVerificationManifest(source.Type, source.Manifest); err != nil {
		return nil, fmt.Errorf("component %q snapshot manifest invalid: %w", source.Name, err)
	}
	result := &ExtractResult{RunID: selected.Record.RunID, Component: source.Name, Type: source.Type, ManifestVerified: true}
	switch source.Type {
	case "postgres", "mysql", "sqlite":
		path, bytes, err := extractDatabaseStream(ctx, rt.Restic, source, toDir)
		if err != nil {
			return nil, err
		}
		result.Path = path
		result.Bytes = bytes
	case "volume", "path":
		path, err := extractTree(ctx, rt.Restic, source, toDir)
		if err != nil {
			return nil, err
		}
		result.Path = path
		result.Bytes = source.Manifest.TotalBytes
	default:
		return nil, fmt.Errorf("unsupported component type %q", source.Type)
	}
	return result, nil
}

func findExtractComponent(cfg *config.Config, record s3store.RunRecord, name string) (s3store.ComponentRecord, error) {
	sourceByName := map[string]s3store.ComponentRecord{}
	for _, component := range record.Components {
		sourceByName[component.Name] = component
	}
	if source, ok := sourceByName[name]; ok {
		return source, nil
	}
	if driver, ok := cfg.Drivers[name]; ok {
		source, found, err := resolveSourceComponent(name, driver, sourceByName, nil)
		if err != nil {
			return s3store.ComponentRecord{}, err
		}
		if found {
			return source, nil
		}
	}
	return s3store.ComponentRecord{}, fmt.Errorf("component %q not found in run %s", name, record.RunID)
}

const maxExtractTarEntries = 4

func extractDatabaseStream(ctx context.Context, restic *resticx.Client, source s3store.ComponentRecord, toDir string) (string, int64, error) {
	if source.Type == "sqlite" {
		return extractDatabaseFile(ctx, restic, source, toDir, "/db.sqlite", "db.sqlite")
	}
	if source.Type == "postgres" {
		switch source.GlobalsPolicy {
		case "iac":
			return extractDatabaseFile(ctx, restic, source, toDir, "/db.dump", "db.dump")
		case "tar":
			return extractPostgresTar(ctx, restic, source, toDir)
		default:
			return "", 0, fmt.Errorf("unsupported postgres globals policy %q", source.GlobalsPolicy)
		}
	}
	return extractDatabaseFile(ctx, restic, source, toDir, "/db.sql", "db.sql")
}

func extractDatabaseFile(ctx context.Context, restic *resticx.Client, source s3store.ComponentRecord, toDir, snapshotPath, outputName string) (string, int64, error) {
	if err := ensureExtractTargetAbsent(toDir); err != nil {
		return "", 0, err
	}
	if err := os.Mkdir(toDir, 0o700); err != nil {
		return "", 0, fmt.Errorf("create extraction directory %s: %w", toDir, err)
	}
	output := filepath.Join(toDir, outputName)
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = os.Remove(toDir)
		return "", 0, fmt.Errorf("create extracted dump %s: %w", output, err)
	}
	hasher := sha256.New()
	counter := &core.CountingWriter{}
	dumpErr := restic.DumpTo(ctx, source.SnapshotID, snapshotPath, true, io.MultiWriter(file, hasher, counter))
	closeErr := file.Close()
	if dumpErr != nil {
		_ = os.Remove(output)
		_ = os.Remove(toDir)
		return "", 0, fmt.Errorf("extract %s snapshot: %w", source.Type, dumpErr)
	}
	if closeErr != nil {
		_ = os.Remove(output)
		_ = os.Remove(toDir)
		return "", 0, fmt.Errorf("close extracted dump %s: %w", output, closeErr)
	}
	actual := hex.EncodeToString(hasher.Sum(nil))
	if actual != source.Manifest.StreamSHA256 {
		_ = os.Remove(output)
		_ = os.Remove(toDir)
		return "", 0, fmt.Errorf("extracted %s stream hash mismatch: got %s, want %s", source.Type, actual, source.Manifest.StreamSHA256)
	}
	return output, counter.Count, nil
}

func extractPostgresTar(ctx context.Context, restic *resticx.Client, source s3store.ComponentRecord, toDir string) (string, int64, error) {
	if err := ensureExtractTargetAbsent(toDir); err != nil {
		return "", 0, err
	}
	if err := os.Mkdir(toDir, 0o700); err != nil {
		return "", 0, fmt.Errorf("create extraction directory %s: %w", toDir, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(toDir)
		}
	}()
	reader, writer := io.Pipe()
	dumpErrCh := make(chan error, 1)
	go func() {
		dumpErr := restic.DumpTo(ctx, source.SnapshotID, "/component.tar", true, writer)
		if dumpErr != nil {
			_ = writer.CloseWithError(dumpErr)
		} else {
			_ = writer.Close()
		}
		dumpErrCh <- dumpErr
	}()
	actual, dumpBytes, globalsActual, extractErr := extractPostgresTarEntries(tar.NewReader(reader), toDir)
	if extractErr != nil {
		_ = reader.CloseWithError(extractErr)
	} else {
		_, _ = io.Copy(io.Discard, reader)
		_ = reader.Close()
	}
	dumpErr := <-dumpErrCh
	if extractErr != nil {
		if dumpErr != nil && extractErr.Error() == "postgres snapshot tar is missing db.dump" {
			return "", 0, fmt.Errorf("extract %s snapshot: %w", source.Type, dumpErr)
		}
		return "", 0, extractErr
	}
	if dumpErr != nil {
		return "", 0, fmt.Errorf("extract %s snapshot: %w", source.Type, dumpErr)
	}
	if actual != source.Manifest.StreamSHA256 {
		return "", 0, fmt.Errorf("extracted %s stream hash mismatch: got %s, want %s", source.Type, actual, source.Manifest.StreamSHA256)
	}
	if source.Manifest.GlobalsSHA256 == "" {
		return "", 0, fmt.Errorf("component %q manifest is missing globals_sha256 for globals=tar", source.Name)
	}
	if globalsActual != source.Manifest.GlobalsSHA256 {
		return "", 0, fmt.Errorf("extracted %s globals hash mismatch: got %s, want %s", source.Type, globalsActual, source.Manifest.GlobalsSHA256)
	}
	cleanup = false
	return filepath.Join(toDir, "db.dump"), dumpBytes, nil
}

func extractPostgresTarEntries(reader *tar.Reader, toDir string) (string, int64, string, error) {
	seen := map[string]bool{}
	hasher := sha256.New()
	globalsHasher := sha256.New()
	entries := 0
	var dumpBytes int64
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", 0, "", fmt.Errorf("parse postgres snapshot tar: %w", err)
		}
		entries++
		if entries > maxExtractTarEntries {
			return "", 0, "", fmt.Errorf("postgres snapshot tar exceeds %d entries", maxExtractTarEntries)
		}
		if seen[header.Name] {
			return "", 0, "", fmt.Errorf("duplicate postgres snapshot tar entry %q", header.Name)
		}
		seen[header.Name] = true
		if header.Typeflag != tar.TypeReg {
			return "", 0, "", fmt.Errorf("postgres snapshot tar entry %q must be a regular file", header.Name)
		}
		switch header.Name {
		case "db.dump":
			written, err := extractTarEntryFile(reader, filepath.Join(toDir, "db.dump"), header.Size, 0, hasher)
			if err != nil {
				return "", 0, "", fmt.Errorf("extract postgres snapshot tar entry db.dump: %w", err)
			}
			dumpBytes = written
		case "globals.sql":
			if _, err := extractTarEntryFile(reader, filepath.Join(toDir, "globals.sql"), header.Size, core.MaxExtractGlobalsBytes, globalsHasher); err != nil {
				return "", 0, "", fmt.Errorf("extract postgres snapshot tar entry globals.sql: %w", err)
			}
		default:
			return "", 0, "", fmt.Errorf("unexpected postgres snapshot tar entry %q", header.Name)
		}
	}
	if !seen["db.dump"] {
		return "", 0, "", fmt.Errorf("postgres snapshot tar is missing db.dump")
	}
	return hex.EncodeToString(hasher.Sum(nil)), dumpBytes, hex.EncodeToString(globalsHasher.Sum(nil)), nil
}

func extractTarEntryFile(reader io.Reader, output string, headerSize, maxBytes int64, hasher io.Writer) (int64, error) {
	if headerSize < 0 || (maxBytes > 0 && headerSize > maxBytes) {
		return 0, fmt.Errorf("entry size %d exceeds %d bytes", headerSize, maxBytes)
	}
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	writers := []io.Writer{file}
	if hasher != nil {
		writers = append(writers, hasher)
	}
	var source io.Reader = reader
	if maxBytes > 0 {
		source = io.LimitReader(reader, maxBytes+1)
	}
	written, copyErr := io.Copy(io.MultiWriter(writers...), source)
	closeErr := file.Close()
	if copyErr != nil {
		return 0, copyErr
	}
	if maxBytes > 0 && written > maxBytes {
		return 0, fmt.Errorf("entry exceeds %d bytes", maxBytes)
	}
	if closeErr != nil {
		return 0, closeErr
	}
	if written != headerSize {
		return 0, fmt.Errorf("entry size %d does not match header size %d", written, headerSize)
	}
	return written, nil
}

func extractTree(ctx context.Context, restic *resticx.Client, source s3store.ComponentRecord, toDir string) (string, error) {
	if err := ensureExtractTargetAbsent(toDir); err != nil {
		return "", err
	}
	parent := filepath.Dir(toDir)
	parentInfo, err := os.Lstat(parent)
	if err != nil || parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
		return "", fmt.Errorf("extraction parent %s must be an existing non-symlink directory", parent)
	}
	tempDir, err := os.MkdirTemp(parent, ".fudge-extract-")
	if err != nil {
		return "", fmt.Errorf("create extraction staging: %w", err)
	}
	defer os.RemoveAll(tempDir)
	restored, err := restoreAndVerifyTree(ctx, restic, source, tempDir)
	if err != nil {
		return "", err
	}
	return moveExtractedTree(restored, toDir, source.Type)
}

func restoreAndVerifyTree(ctx context.Context, restic *resticx.Client, source s3store.ComponentRecord, tempDir string) (string, error) {
	restoreRoot := filepath.Join(tempDir, "restore")
	if err := restic.Restore(ctx, source.SnapshotID, restoreRoot, true); err != nil {
		return "", fmt.Errorf("extract %s snapshot: %w", source.Type, err)
	}
	restoreInfo, err := os.Lstat(restoreRoot)
	if err != nil || restoreInfo.Mode()&os.ModeSymlink != 0 || !restoreInfo.IsDir() {
		return "", fmt.Errorf("extracted %s restore root is not a non-symlink directory", source.Type)
	}
	sourcePath, err := extractSourcePath(ctx, restic, source)
	if err != nil {
		return "", err
	}
	restored, err := drivers.StagedPath(restoreRoot, sourcePath)
	if err != nil {
		return "", fmt.Errorf("resolve extracted %s path: %w", source.Type, err)
	}
	if err := drivers.VerifyExtractedTreeManifest(restored, source.Manifest); err != nil {
		return "", fmt.Errorf("extracted %s verification: %w", source.Type, err)
	}
	return restored, nil
}

func extractSourcePath(ctx context.Context, restic *resticx.Client, source s3store.ComponentRecord) (string, error) {
	if source.Path != "" {
		return source.Path, nil
	}
	paths, err := restic.SnapshotPaths(ctx, source.SnapshotID, true)
	if err != nil {
		return "", fmt.Errorf("resolve %s snapshot source path: %w", source.Type, err)
	}
	if len(paths) == 0 {
		return "", fmt.Errorf("%s snapshot %s has no recorded path", source.Type, source.SnapshotID)
	}
	return paths[0], nil
}

func moveExtractedTree(restored, toDir, sourceType string) (string, error) {
	if err := ensureExtractTargetAbsent(toDir); err != nil {
		return "", err
	}
	info, err := os.Lstat(restored)
	if err != nil {
		return "", fmt.Errorf("inspect extracted %s: %w", sourceType, err)
	}
	if info.IsDir() {
		if err := os.Rename(restored, toDir); err != nil {
			return "", fmt.Errorf("move extracted directory to %s: %w", toDir, err)
		}
		return toDir, nil
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("extracted %s has unsupported file type", sourceType)
	}
	if err := os.Mkdir(toDir, 0o700); err != nil {
		return "", fmt.Errorf("create extraction directory %s: %w", toDir, err)
	}
	output := filepath.Join(toDir, filepath.Base(restored))
	if err := os.Rename(restored, output); err != nil {
		_ = os.Remove(toDir)
		return "", fmt.Errorf("move extracted file to %s: %w", output, err)
	}
	return output, nil
}

func ensureExtractTargetAbsent(toDir string) error {
	if _, err := os.Lstat(toDir); err == nil {
		return fmt.Errorf("%w: extraction target %s already exists", config.ErrUsage, toDir)
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}
