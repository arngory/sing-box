package boxdd

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// logFilter is Options.LogFilter (niko): nil keeps the log and the reports as they are, as upstream's boxdd does.
var logFilter func(text string) string

// filteredExtensions are those of a report's files of text, which may carry what the filter leaves out: the logs, the
// config snapshot, the metadata, a power report's timeline and events (the dialer's server among them), an OOM
// report's connections. A profile (.pb, .pb.gz) is no text and goes as it is.
var filteredExtensions = []string{".log", ".json", ".jsonl", ".txt"}

func filteredReportFile(fileName string) bool {
	extension := strings.ToLower(filepath.Ext(fileName))
	for _, filtered := range filteredExtensions {
		if extension == filtered {
			return true
		}
	}
	return false
}

// filterReportFile is a report's file as it leaves the daemon: through logFilter where it is text.
func filterReportFile(fileName string, content []byte) []byte {
	if logFilter == nil || !filteredReportFile(fileName) {
		return content
	}
	return []byte(logFilter(string(content)))
}

// filterReportFiles puts the text files of the report's copy at directory through logFilter before it is archived.
func filterReportFiles(directory string) error {
	if logFilter == nil {
		return nil
	}
	return filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !entry.Type().IsRegular() || !filteredReportFile(entry.Name()) {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(path, filterReportFile(entry.Name(), content), 0o600)
	})
}

// filteringWriter puts what is written to w through logFilter first: the daemon's own log on its standard error
// (the system's journal), which the core's lines reach where it has no platform writer.
type filteringWriter struct{ w io.Writer }

func (f filteringWriter) Write(p []byte) (int, error) {
	if _, err := f.w.Write([]byte(logFilter(string(p)))); err != nil {
		return 0, err
	}
	return len(p), nil
}
