package scanner

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
)

// DefaultMaxFileSize is the default size limit; larger files are skipped
// (generated bundles, dumps) and reported as warnings.
const DefaultMaxFileSize int64 = 5 << 20

// skipDirNames are never descended into (unless given explicitly as root).
var skipDirNames = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"vendor":       {},
}

// skipFileNames are lock files full of hashes that would only produce noise.
var skipFileNames = map[string]struct{}{
	"go.sum":            {},
	"package-lock.json": {},
	"yarn.lock":         {},
	"pnpm-lock.yaml":    {},
}

// Config describes one scan run.
type Config struct {
	// Root is the directory (or single file) to scan.
	Root string
	// Options selects the detectors.
	Options Options
	// Workers is the number of parallel file scanners; <= 0 means NumCPU.
	Workers int
	// Ignore holds path exclusions; may be nil.
	Ignore *IgnoreList
	// MaxFileSize skips bigger files; <= 0 means DefaultMaxFileSize.
	MaxFileSize int64
}

// Result is the outcome of a scan. Findings are sorted deterministically.
type Result struct {
	FilesScanned int
	Findings     []Finding
	Warnings     []string
}

type job struct {
	path string // path on disk
	rel  string // slash-separated path relative to the root, used in reports
}

type fileResult struct {
	findings []Finding
	warning  string
	scanned  bool
}

// Scan walks cfg.Root and scans every eligible file using a bounded worker
// pool. One goroutine walks the tree and feeds a jobs channel, N workers
// consume it, and the calling goroutine collects results. The final report
// is sorted so output does not depend on goroutine scheduling.
func Scan(ctx context.Context, cfg Config) (Result, error) {
	if _, err := os.Stat(cfg.Root); err != nil {
		return Result{}, fmt.Errorf("scan root: %w", err)
	}
	workers := cfg.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	maxSize := cfg.MaxFileSize
	if maxSize <= 0 {
		maxSize = DefaultMaxFileSize
	}

	jobs := make(chan job)
	results := make(chan fileResult)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				results <- scanFile(j, cfg.Options)
			}
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	// walkWarnings and walkErr are written by the walker goroutine and read
	// below only after `results` is closed. That close happens after every
	// worker exits, which happens after `jobs` is closed, which happens after
	// the writes - so the reads are properly synchronised.
	var (
		walkWarnings []string
		walkErr      error
	)
	go func() {
		defer close(jobs)
		walkWarnings, walkErr = walkTree(ctx, cfg, maxSize, jobs)
	}()

	var res Result
	for fr := range results {
		if fr.scanned {
			res.FilesScanned++
		}
		res.Findings = append(res.Findings, fr.findings...)
		if fr.warning != "" {
			res.Warnings = append(res.Warnings, fr.warning)
		}
	}
	res.Warnings = append(res.Warnings, walkWarnings...)

	if walkErr != nil {
		return Result{}, fmt.Errorf("walk %s: %w", cfg.Root, walkErr)
	}

	slices.SortFunc(res.Findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line),
			cmp.Compare(a.RuleID, b.RuleID),
			cmp.Compare(a.Match, b.Match),
		)
	})
	slices.Sort(res.Warnings)
	return res, nil
}

// walkTree walks the root and sends one job per eligible file.
func walkTree(ctx context.Context, cfg Config, maxSize int64, jobs chan<- job) ([]string, error) {
	var warnings []string
	err := filepath.WalkDir(cfg.Root, func(p string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", p, err))
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		isRoot := p == cfg.Root

		if d.IsDir() {
			if isRoot {
				return nil
			}
			if _, skip := skipDirNames[d.Name()]; skip {
				return filepath.SkipDir
			}
			if cfg.Ignore.Matches(relSlash(cfg.Root, p) + "/") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlinks, sockets, devices
		}
		if _, skip := skipFileNames[d.Name()]; skip {
			return nil
		}

		rel := filepath.Base(p)
		if !isRoot {
			rel = relSlash(cfg.Root, p)
		}
		if cfg.Ignore.Matches(rel) {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", rel, err))
			return nil
		}
		if info.Size() > maxSize {
			warnings = append(warnings, fmt.Sprintf("%s: skipped, larger than %d bytes", rel, maxSize))
			return nil
		}

		select {
		case jobs <- job{path: p, rel: rel}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	return warnings, err
}

// relSlash returns path p relative to root with forward slashes.
func relSlash(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(rel)
}

// scanFile reads one file safely: it sniffs the first bytes to skip binary
// files, then streams the rest line by line without loading it all in memory.
func scanFile(j job, opts Options) fileResult {
	f, err := os.Open(j.path)
	if err != nil {
		return fileResult{warning: fmt.Sprintf("%s: %v", j.rel, err)}
	}
	defer f.Close()

	sample := make([]byte, sniffLen)
	n, err := io.ReadFull(f, sample)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fileResult{warning: fmt.Sprintf("%s: %v", j.rel, err)}
	}
	sample = sample[:n]
	if LooksBinary(sample) {
		return fileResult{}
	}

	findings, err := ScanReader(j.rel, io.MultiReader(bytes.NewReader(sample), f), opts)
	res := fileResult{findings: findings, scanned: true}
	if err != nil {
		res.warning = err.Error()
	}
	return res
}
