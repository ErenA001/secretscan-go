// Command secretscan scans a directory tree for accidentally committed
// secrets (API keys, tokens, private keys) and exits non-zero when any are
// found, which makes it suitable for CI pipelines and pre-commit hooks.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"

	"github.com/ErenA001/secretscan-go/internal/scanner"
)

// Exit code contract (documented in README.md).
const (
	exitOK       = 0 // scan finished, nothing found
	exitFindings = 1 // scan finished, at least one secret found
	exitError    = 2 // usage or runtime error
)

// Supported output formats.
const (
	formatText = "text"
	formatJSON = "json"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is the testable entry point: it takes explicit arguments and writers
// and returns the process exit code instead of calling os.Exit.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("secretscan", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintf(flags.Output(), "Usage: secretscan [flags] [path]\n\nFlags:\n")
		flags.PrintDefaults()
	}

	format := flags.String("format", formatText, "output format: text or json")
	threshold := flags.Float64("entropy-threshold", scanner.DefaultEntropyThreshold,
		"Shannon entropy threshold (bits per character) for the entropy stage")
	noEntropy := flags.Bool("no-entropy", false, "disable the entropy stage (rules only)")
	workers := flags.Int("workers", 0, "number of parallel workers (0 = number of CPUs)")
	maxSize := flags.Int64("max-size", scanner.DefaultMaxFileSize, "skip files larger than this many bytes")
	ignoreFile := flags.String("ignore-file", "",
		"path to an ignore file (default: "+scanner.IgnoreFileName+" next to the scan root)")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitError
	}
	if flags.NArg() > 1 {
		fmt.Fprintln(stderr, "secretscan: expected at most one path argument")
		flags.Usage()
		return exitError
	}
	root := "."
	if flags.NArg() == 1 {
		root = flags.Arg(0)
	}

	if *format != formatText && *format != formatJSON {
		fmt.Fprintf(stderr, "secretscan: unknown format %q (use %s or %s)\n", *format, formatText, formatJSON)
		return exitError
	}
	if *threshold <= 0 || *threshold > scanner.MaxEntropyBits {
		fmt.Fprintf(stderr, "secretscan: -entropy-threshold must be in (0, %v]\n", scanner.MaxEntropyBits)
		return exitError
	}

	ignore, err := loadIgnore(root, *ignoreFile)
	if err != nil {
		fmt.Fprintf(stderr, "secretscan: %v\n", err)
		return exitError
	}

	opts := scanner.DefaultOptions()
	opts.EntropyEnabled = !*noEntropy
	opts.EntropyThreshold = *threshold

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	res, err := scanner.Scan(ctx, scanner.Config{
		Root:        root,
		Options:     opts,
		Workers:     *workers,
		Ignore:      ignore,
		MaxFileSize: *maxSize,
	})
	if err != nil {
		fmt.Fprintf(stderr, "secretscan: %v\n", err)
		return exitError
	}

	switch *format {
	case formatJSON:
		err = scanner.WriteJSON(stdout, res)
	default:
		for _, w := range res.Warnings {
			fmt.Fprintf(stderr, "warning: %s\n", w)
		}
		err = scanner.WriteText(stdout, res)
	}
	if err != nil {
		fmt.Fprintf(stderr, "secretscan: write report: %v\n", err)
		return exitError
	}

	if len(res.Findings) > 0 {
		return exitFindings
	}
	return exitOK
}

// loadIgnore loads the ignore list. An explicitly requested file must exist;
// the default file is optional.
func loadIgnore(root, explicit string) (*scanner.IgnoreList, error) {
	path := explicit
	if path == "" {
		path = filepath.Join(ignoreBaseDir(root), scanner.IgnoreFileName)
	}
	list, err := scanner.LoadIgnoreFile(path)
	if err != nil {
		if explicit == "" && errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return list, nil
}

// ignoreBaseDir returns the directory in which the default ignore file lives.
func ignoreBaseDir(root string) string {
	info, err := os.Stat(root)
	if err == nil && !info.IsDir() {
		return filepath.Dir(root)
	}
	return root
}
