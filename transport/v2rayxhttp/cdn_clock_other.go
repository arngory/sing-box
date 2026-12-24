//go:build !linux

package v2rayxhttp

import "time"

var cdnStarted = time.Now()

func cdnNow() int64 { return cdnAwake() }

func cdnAwake() int64 { return int64(time.Since(cdnStarted)) + 1 }
