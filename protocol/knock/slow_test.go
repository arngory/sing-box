package knock

import (
	"runtime"
	"time"
)

// within is a bound on a wall-clock time that is the feature's (a hedge acts after hedgeDelay, not after the dial's
// own timeout), with room for a slow runner: Windows' timers tick every 15.6 ms and CI's cores are few, the race
// detector slows the code by several times. Where it is slow the bound grows by 60 %, but never to where a wrong
// outcome would also fit: not past 1.4 s where the wrong one is a hedge's delay (1.5 s), nor past 4.5 s where it is
// the dial's timeout (5 s, C.TCPConnectTimeout). What a test proves by counts and order does not use it.
func within(d time.Duration) time.Duration {
	if runtime.GOOS != "windows" && !raceDetector {
		return d
	}
	limit := 4500 * time.Millisecond
	if d < hedgeDelay {
		limit = hedgeDelay - 100*time.Millisecond
	}
	return min(d*8/5, max(limit, d))
}
