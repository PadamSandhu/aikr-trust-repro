package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	kesverify "github.com/PadamSandhu/aikr-trust-repro/kesverify"
)

func main() {
	suiteDir := ".."
	var full bool
	for _, arg := range os.Args[1:] {
		if arg == "--full" {
			full = true
			continue
		}
		if strings.HasPrefix(arg, "-") {
			fmt.Fprintf(os.Stderr, "usage: kes-verify [--full] [suite-dir] (unknown flag: %s)\n", arg)
			os.Exit(2)
		}
		suiteDir = arg
	}
	absDir, err := filepath.Abs(suiteDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "resolving suite path: %v\n", err)
		os.Exit(2)
	}

	report, err := kesverify.RunSuite(absDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "kes-verify error: %v\n", err)
		os.Exit(2)
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")

	if full {
		fullOut := struct {
			Engine              string                       `json:"engine"`
			GoVersion           string                       `json:"goVersion"`
			Platform            string                       `json:"platform"`
			SHA256FilesVerified int                          `json:"sha256FilesVerified"`
			Passed              int                          `json:"passed"`
			Total               int                          `json:"total"`
			Cases               map[string]kesverify.Outcome `json:"cases"`
			Mutations           map[string]kesverify.Outcome `json:"mutations"`
			Mismatches          []kesverify.Mismatch         `json:"mismatches"`
		}{
			Engine:              report.Engine,
			GoVersion:           runtime.Version(),
			Platform:            runtime.GOOS + "/" + runtime.GOARCH,
			SHA256FilesVerified: report.SHA256FilesVerified,
			Passed:              report.Passed,
			Total:               report.Total,
			Cases:               report.Cases,
			Mutations:           report.Mutations,
			Mismatches:          report.Mismatches,
		}
		if err := enc.Encode(fullOut); err != nil {
			fmt.Fprintf(os.Stderr, "encoding output: %v\n", err)
			os.Exit(2)
		}
	} else {
		summary := struct {
			Engine              string               `json:"engine"`
			GoVersion           string               `json:"goVersion"`
			Platform            string               `json:"platform"`
			SHA256FilesVerified int                  `json:"sha256FilesVerified"`
			Passed              int                  `json:"passed"`
			Total               int                  `json:"total"`
			Mismatches          []kesverify.Mismatch `json:"mismatches"`
		}{
			Engine:              report.Engine,
			GoVersion:           runtime.Version(),
			Platform:            runtime.GOOS + "/" + runtime.GOARCH,
			SHA256FilesVerified: report.SHA256FilesVerified,
			Passed:              report.Passed,
			Total:               report.Total,
			Mismatches:          report.Mismatches,
		}
		if err := enc.Encode(summary); err != nil {
			fmt.Fprintf(os.Stderr, "encoding output: %v\n", err)
			os.Exit(2)
		}
	}
	if len(report.Mismatches) > 0 {
		os.Exit(1)
	}
}
