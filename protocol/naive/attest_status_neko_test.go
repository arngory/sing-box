package naive

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
)

// A 403 with Niko-Refused is the flow's refusal, attest and attest-required heard by the app, policy not.
func TestNekoAttestRefused(t *testing.T) {
	for _, value := range []string{"attest", "attest-required", "policy"} {
		var heard []string
		conn := &statusConn{
			Conn:      &scriptedConn{reads: []func(p []byte) (int, error){data("x")}},
			ctx:       context.Background(),
			logger:    log.NewNOPFactory().Logger(),
			headers:   answeredWith(map[string]string{":status": "403", "Niko-Refused": value}),
			onRefused: func(v string) { heard = append(heard, v) },
		}
		_, err := conn.Read(make([]byte, 8))
		var refusal *attestRefusal
		if !errors.As(err, &refusal) || refusal.value != value {
			t.Fatalf("%s: %v", value, err)
		}
		if reported := len(heard) == 1 && heard[0] == value; reported != (value != "policy") {
			t.Errorf("%s: heard %v", value, heard)
		}
	}
}

// A flow with a tag waits for the answer and is never handed over without it.
func TestNekoAttestMustAnswer(t *testing.T) {
	defer func(fallback time.Duration) { awaitFallback = fallback }(awaitFallback)
	awaitFallback = 10 * time.Millisecond
	conn := &statusConn{
		Conn:       &scriptedConn{},
		ctx:        context.Background(),
		logger:     log.NewNOPFactory().Logger(),
		headers:    func(ctx context.Context) (map[string]string, error) { <-ctx.Done(); return nil, ctx.Err() },
		mustAnswer: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := conn.await(ctx); err == nil {
		t.Fatal("handed over without an answer")
	}
}
