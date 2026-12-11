package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"
)

// A message goes through the program's filter before the service keeps it or sends it; without one it stays.
func TestNekoLogFilter(t *testing.T) {
	redact := func(message string) string { return strings.ReplaceAll(message, "hunter2", "<redacted>") }
	s := NewStartedService(ServiceOptions{Context: context.Background(), LogMaxLines: 10, LogFilter: redact})
	subscription, done, err := s.logObserver.Subscribe()
	if err != nil {
		t.Fatal(err)
	}
	defer s.logObserver.UnSubscribe(subscription)
	s.WriteMessage(log.LevelInfo, `outbound "password": "hunter2"`)
	if saved := s.SavedLog(); len(saved) != 1 || saved[0].Message != `outbound "password": "<redacted>"` {
		t.Fatalf("kept: %v", saved)
	}
	select {
	case entry := <-subscription:
		if entry.Message != `outbound "password": "<redacted>"` {
			t.Fatalf("sent: %q", entry.Message)
		}
	case <-done:
		t.Fatal("no message sent")
	}

	plain := NewStartedService(ServiceOptions{Context: context.Background(), LogMaxLines: 10})
	plain.WriteMessage(log.LevelInfo, "hunter2")
	if saved := plain.SavedLog(); len(saved) != 1 || saved[0].Message != "hunter2" {
		t.Fatalf("without a filter: %v", saved)
	}
}

// The lines kept go through the filter again as SubscribeLog sends them: what it leaves out may have grown since.
func TestNekoLogFilterSavedLines(t *testing.T) {
	secret := "first"
	filter := func(message string) string { return strings.ReplaceAll(message, secret, "<redacted>") }
	s := NewStartedService(ServiceOptions{Context: context.Background(), LogMaxLines: 10, LogFilter: filter})
	s.WriteMessage(log.LevelInfo, "dial later.example")
	secret = "later.example"
	if message := s.keptMessage(s.SavedLog()[0].Message); message != "dial <redacted>" {
		t.Fatalf("sent: %q", message)
	}
}
