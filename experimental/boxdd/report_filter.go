package boxdd

import (
	"os"
	"path/filepath"
)

// logFilter is Options.LogFilter (niko): nil keeps the log and the reports as they are, as upstream's boxdd does.
var logFilter func(text string) string

// filteredReportFiles are a report's files of text that may carry secrets: the Go runtime's and the native log, and
// the snapshot of the config the core ran.
var filteredReportFiles = []string{goLogFileName, nativeLogFileName, configSnapshotFileName}

// filterReportFile is a report's file as it leaves the daemon: through logFilter where it is one of
// filteredReportFiles.
func filterReportFile(fileName string, content []byte) []byte {
	if logFilter == nil {
		return content
	}
	for _, name := range filteredReportFiles {
		if name == fileName {
			return []byte(logFilter(string(content)))
		}
	}
	return content
}

// filterReportFiles puts the files of the report's copy at directory through logFilter before it is archived.
func filterReportFiles(directory string) error {
	if logFilter == nil {
		return nil
	}
	for _, name := range filteredReportFiles {
		path := filepath.Join(directory, name)
		content, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		err = os.WriteFile(path, filterReportFile(name, content), 0o600)
		if err != nil {
			return err
		}
	}
	return nil
}
