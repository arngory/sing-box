package group

import (
	"errors"
	"testing"
	"time"
)

type passingError struct{ error }

func (passingError) EntryPassing() bool { return true }

// A refusal that ends by itself is asked about again soon, for two minutes; then as seldom as any other.
func TestNekoRelayPassing(t *testing.T) {
	passing := passingError{errors.New("not learnt yet")}
	relay := &Relay{}
	down := func(why error) time.Duration {
		if !relay.setDown(0, true, why) {
			t.Fatal("another network")
		}
		return time.Until(relay.tcp.until).Round(time.Second)
	}
	if got := down(errors.New("refused")); got != relayDownFor {
		t.Fatal("any refusal: ", got)
	}
	if got := down(passing); got != relayPassingFor {
		t.Fatal("a passing one: ", got)
	}
	relay.tcp.passingSince = relay.tcp.passingSince.Add(-relayPassingLimit)
	if got := down(passing); got != relayDownFor {
		t.Fatal("one that does not pass: ", got)
	}
	relay.tcp.until = time.Now().Round(0).Add(-relayPassingGap - time.Second)
	if got := down(passing); got != relayPassingFor {
		t.Fatal("long after: ", got)
	}
	relay.tcp.passingSince = relay.tcp.passingSince.Add(-relayPassingLimit)
	relay.setWorked(0)
	if got := down(passing); got != relayPassingFor {
		t.Fatal("after the entry worked: ", got)
	}
}
