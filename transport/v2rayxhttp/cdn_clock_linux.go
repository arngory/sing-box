package v2rayxhttp

import (
	"time"

	"golang.org/x/sys/unix"
)

// cdnNow is in ns, of a clock that nobody sets and that goes on while a phone sleeps: a connection is as old as it is.
func cdnNow() int64 {
	var now unix.Timespec
	if unix.ClockGettime(unix.CLOCK_BOOTTIME, &now) != nil {
		return cdnAwake()
	}
	return now.Nano()
}

var cdnStarted = time.Now()

// cdnAwake is cdnNow without the sleep.
func cdnAwake() int64 { return int64(time.Since(cdnStarted)) + 1 }
