// Command gopkg-scan inspects npm tarballs (.tgz) and PyPI wheels (.whl) or
// sdists (.tar.gz) in memory using go-pkg, reporting install-time reachability,
// unpacked obfuscated payloads, and cross-version capability diffs.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/cawalch/go-pkg"
	"github.com/cawalch/go-pkg/force"
	"github.com/cawalch/go-pkg/unpack"
)

const maxArchiveReadBytes = 32 << 20
const maxMemberReadBytes = 2 << 20

type scanResult struct {
	Archive      string                 `json:"archive"`
	Manifest     pkg.Manifest           `json:"manifest"`
	Reachability pkg.ReachabilityReport `json:"reachability"`
	Unpacked     []unpackedSummary      `json:"unpacked,omitempty"`
	Forced       []forcedSummary        `json:"forced,omitempty"`
}

type unpackedSummary struct {
	File      string `json:"file"`
	Transform string `json:"transform"`
	Preview   string `json:"preview"`
}

type forcedSummary struct {
	File  string      `json:"file"`
	Trace force.Trace `json:"trace"`
}

func main() {
	archivePath := flag.String("archive", "", "path to an npm .tgz, PyPI .whl, or PyPI .tar.gz archive")
	diffMode := flag.Bool("diff", false, "compare two archives passed as positional arguments: v1 v2")
	asJSON := flag.Bool("json", false, "output JSON instead of human-readable text")
	flag.Parse()

	if *diffMode {
		args := flag.Args()
		if len(args) != 2 {
			fmt.Fprintln(os.Stderr, "usage: gopkg-scan -diff <v1> <v2>")
			os.Exit(2)
		}
		d, err := diffFiles(args[0], args[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "diff error: %v\n", err)
			os.Exit(1)
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(d)
			return
		}
		printDiff(args[0], args[1], d)
		return
	}

	target := *archivePath
	if target == "" && flag.NArg() == 1 {
		target = flag.Arg(0)
	}
	if target == "" {
		fmt.Fprintln(os.Stderr, "usage: gopkg-scan [-json] <archive> | gopkg-scan -diff [-json] <v1> <v2>")
		os.Exit(2)
	}

	res, err := scanFile(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan error: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
		return
	}
	printScan(res)
}

func scanFile(p string) (scanResult, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return scanResult{}, err
	}
	return scanArchive(p, data)
}

func diffFiles(v1Path, v2Path string) (pkg.ArchiveDiff, error) {
	d1, err := os.ReadFile(v1Path)
	if err != nil {
		return pkg.ArchiveDiff{}, err
	}
	d2, err := os.ReadFile(v2Path)
	if err != nil {
		return pkg.ArchiveDiff{}, err
	}
	m1, f1, err := loadArchive(v1Path, d1)
	if err != nil {
		return pkg.ArchiveDiff{}, err
	}
	m2, f2, err := loadArchive(v2Path, d2)
	if err != nil {
		return pkg.ArchiveDiff{}, err
	}
	return pkg.DiffArchives(m1, m2, f1, f2), nil
}

func scanArchive(name string, data []byte) (scanResult, error) {
	m, files, err := loadArchive(name, data)
	if err != nil {
		return scanResult{}, err
	}
	rep := pkg.ReachabilityGraph(m, files)
	var unpacked []unpackedSummary
	var forced []forcedSummary
	for _, rf := range rep.ReachableFiles {
		src := files[rf]
		if pkg.IsGeneratedJS(src) {
			continue
		}
		for _, p := range unpack.Extract(src) {
			prev := string(p.Decoded)
			if len(prev) > 120 {
				prev = prev[:120] + "..."
			}
			unpacked = append(unpacked, unpackedSummary{
				File:      rf,
				Transform: p.Transform,
				Preview:   prev,
			})
		}
		lower := strings.ToLower(rf)
		var lang force.Language
		var runForce bool
		switch {
		case strings.HasSuffix(lower, ".js") || strings.HasSuffix(lower, ".mjs") || strings.HasSuffix(lower, ".cjs"):
			lang = force.LangJS
			runForce = true
		case strings.HasSuffix(lower, ".py") || strings.HasSuffix(lower, ".pth"):
			lang = force.LangPy
			runForce = true
		}
		if runForce {
			if tr := force.Run(lang, src); len(tr.Sinks) > 0 {
				forced = append(forced, forcedSummary{File: rf, Trace: tr})
			}
		}
	}
	return scanResult{
		Archive:      name,
		Manifest:     m,
		Reachability: rep,
		Unpacked:     unpacked,
		Forced:       forced,
	}, nil
}

func loadArchive(name string, data []byte) (pkg.Manifest, map[string][]byte, error) {
	lower := strings.ToLower(name)
	files := make(map[string][]byte)
	if strings.HasSuffix(lower, ".whl") || strings.HasSuffix(lower, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return pkg.Manifest{}, nil, err
		}
		var total int64
		for _, zf := range zr.File {
			if zf.FileInfo().IsDir() {
				continue
			}
			rc, err := zf.Open()
			if err != nil {
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(rc, maxMemberReadBytes))
			_ = rc.Close()
			total += int64(len(b))
			if total > maxArchiveReadBytes {
				break
			}
			files[path.Clean(zf.Name)] = b
		}
		parts := strings.Split(filepath.Base(name), "-")
		m := pkg.Manifest{Kind: pkg.KindWheel, Name: parts[0]}
		if len(parts) >= 2 {
			m.Version = parts[1]
		}
		return m, files, nil
	}

	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return pkg.Manifest{}, nil, err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(io.LimitReader(gz, maxArchiveReadBytes))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return pkg.Manifest{}, nil, err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(tr, maxMemberReadBytes))
		files[path.Clean(hdr.Name)] = b
	}

	if raw, ok := files["package/package.json"]; ok {
		m, err := pkg.ParseNPMManifest(raw)
		if err != nil {
			return pkg.Manifest{}, nil, err
		}
		return m, files, nil
	}
	for k, v := range files {
		if path.Base(k) == "package.json" && strings.Count(k, "/") <= 1 {
			m, err := pkg.ParseNPMManifest(v)
			if err != nil {
				return pkg.Manifest{}, nil, err
			}
			return m, files, nil
		}
	}
	for k, v := range files {
		if path.Base(k) == "pyproject.toml" {
			m := pkg.ParsePyProject(v)
			return m, files, nil
		}
	}
	return pkg.Manifest{Kind: pkg.KindSdist}, files, nil
}

func printScan(r scanResult) {
	fmt.Printf("Archive:   %s (%s %s@%s)\n", r.Archive, r.Manifest.Kind, r.Manifest.Name, r.Manifest.Version)
	fmt.Printf("Entries:   %v\n", r.Reachability.EntryPoints)
	fmt.Printf("Reachable: %d file(s)\n", len(r.Reachability.ReachableFiles))
	fmt.Printf("Signals:   network=%v bulk_env=%v secret_env=%v encoded_exec=%v persistence=%v collector=%v\n",
		r.Reachability.HasNetworkCall, r.Reachability.HasBulkEnvRead, r.Reachability.HasSecretEnvRead,
		r.Reachability.HasEncodedExec, r.Reachability.HasPersistence, r.Reachability.HasCollectorURL)
	if len(r.Reachability.URLs) > 0 {
		fmt.Printf("URLs:      %v\n", r.Reachability.URLs)
	}
	for _, u := range r.Unpacked {
		fmt.Printf("Unpacked:  %s [%s] -> %q\n", u.File, u.Transform, u.Preview)
	}
	for _, f := range r.Forced {
		fmt.Printf("Forced:    %s (paths=%d tainted_exfil=%v tainted_exec=%v sinks=%d)\n",
			f.File, f.Trace.PathsExplored, f.Trace.HasTaintedExfil, f.Trace.HasTaintedExec, len(f.Trace.Sinks))
	}
}

func printDiff(v1, v2 string, d pkg.ArchiveDiff) {
	fmt.Printf("Diff:      %s -> %s\n", v1, v2)
	fmt.Printf("RiskSpike: %v (facts_changed=%v added_hook=%v)\n", d.RiskSpike, d.FactsChanged, d.AddedInstallHook)
	fmt.Printf("Added:     network=%v bulk_env=%v secret_env=%v encoded_exec=%v persistence=%v collector=%v\n",
		d.AddedNetworkCall, d.AddedBulkEnvRead, d.AddedSecretEnvRead, d.AddedEncodedExec, d.AddedPersistence, d.AddedCollectorURL)
	if len(d.AddedURLs) > 0 {
		fmt.Printf("URLs+:     %v\n", d.AddedURLs)
	}
}
