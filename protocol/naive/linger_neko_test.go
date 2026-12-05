//go:build with_naive_outbound

package naive

import "time"

// SetHalfCloseLinger sets the linger of the streams dialed from now on, for the tests outside the package
// (naive_test), which do not wait HalfCloseLinger; restore puts it back.
func SetHalfCloseLinger(linger time.Duration) (restore func()) {
	halfCloseLinger = linger
	return func() { halfCloseLinger = HalfCloseLinger }
}
