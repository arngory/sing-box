package boxdd

import (
	"errors"
	"os"
	"testing"
)

func TestNekoRefuseOthersCore(t *testing.T) {
	for _, test := range []struct {
		owner   string
		err     error
		refused bool
	}{
		{owner: "alice"},
		{owner: "bob", refused: true},
		{owner: "", refused: true},
		{err: os.ErrNotExist, refused: true},
		{err: errors.New("unreadable"), refused: true},
	} {
		if err := refuseOthersCore("alice", func() (string, error) { return test.owner, test.err }); (err != nil) != test.refused {
			t.Errorf("%q, %v: %v", test.owner, test.err, err)
		}
	}
}

func TestNekoNewerVersion(t *testing.T) {
	for _, test := range []struct {
		installer, installed string
		newer, fails         bool
	}{
		{installer: "0.2.0", installed: "0.1.0", newer: true},
		{installer: "0.10.0", installed: "0.9.9+3", newer: true},
		{installer: "0.2.0 ", installed: "0.2.0+1"},
		{installer: "0.1.9", installed: "0.2.0"},
		{installer: "1.0.0", installed: "", fails: true},
		{installer: "", installed: "0.1.0", fails: true},
		{installer: "newest", installed: "0.1.0", fails: true},
	} {
		newer, err := newerVersion(test.installer, test.installed)
		if newer != test.newer || (err != nil) != test.fails {
			t.Errorf("%q over %q: %t, %v", test.installer, test.installed, newer, err)
		}
	}
}
