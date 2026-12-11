package boxdd

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A report's logs and config snapshot go through the program's filter as they are read and as they are exported;
// its other files, and everything without a filter, stay as they are.
func TestNekoReportFilter(t *testing.T) {
	defer func(saved func(string) string) { logFilter = saved }(logFilter)
	logFilter = func(text string) string { return strings.ReplaceAll(text, "hunter2", "<redacted>") }

	for _, name := range []string{goLogFileName, nativeLogFileName, configSnapshotFileName} {
		if got := string(filterReportFile(name, []byte("pass hunter2"))); got != "pass <redacted>" {
			t.Fatalf("%s: %q", name, got)
		}
	}
	for _, name := range []string{metadataFileName, "timeline.jsonl", "events.jsonl", "a.connections.json"} {
		if got := string(filterReportFile(name, []byte("hunter2"))); got != "<redacted>" {
			t.Fatalf("%s: %q", name, got)
		}
	}
	if got := string(filterReportFile("a.heap.pb.gz", []byte("hunter2"))); got != "hunter2" {
		t.Fatalf("a profile: %q", got)
	}

	reports := filepath.Join(t.TempDir(), "crash_reports")
	report := filepath.Join(reports, "r1")
	if err := os.MkdirAll(report, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		configSnapshotFileName: `{"password": "hunter2"}`,
		goLogFileName:          "panic near hunter2",
		metadataFileName:       `{"version": "1"}`,
		"events.jsonl":         `{"by":{"server":"hunter2:443"}}`,
		"a.heap.pb.gz":         "hunter2",
		ownerMarkerFileName:    "u1",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(report, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	archive, err := exportReportArchive(reports, "r1", "u1", true, true, false)
	if err != nil {
		t.Fatal(err)
	}
	read, err := zip.NewReader(bytes.NewReader(archive.Data), int64(len(archive.Data)))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range read.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		content, _ := io.ReadAll(r)
		r.Close()
		got[filepath.Base(f.Name)] = string(content)
	}
	if got[configSnapshotFileName] != `{"password": "<redacted>"}` || got[goLogFileName] != "panic near <redacted>" ||
		got["events.jsonl"] != `{"by":{"server":"<redacted>:443"}}` || got["a.heap.pb.gz"] != "hunter2" {
		t.Fatalf("exported: %v", got)
	}
	// the report itself is left as it was
	if kept, _ := os.ReadFile(filepath.Join(report, goLogFileName)); string(kept) != "panic near hunter2" {
		t.Fatalf("the report changed: %q", kept)
	}

	logFilter = nil
	if got := string(filterReportFile(goLogFileName, []byte("hunter2"))); got != "hunter2" {
		t.Fatalf("without a filter: %q", got)
	}
}
