package adapter

import (
	"context"
	"errors"
	"time"
)

// A relay's own entry (raycontrol relay-entry-v1 §14) and the outbound that goes over from it to the node (neko,
// protocol/group.Relay): what the one says of itself to the other.

// EntryOutbound is an outbound whose server can be asked before a flow whether it takes this device now.
type EntryOutbound interface {
	Outbound
	// EntryReady is nil where the server answers and holds the device for proven, or asks for no proof.
	EntryReady(ctx context.Context) error
	// EntryProves: the device proves itself to the server, so a nil of EntryReady is the server's own word. Without a
	// proof nothing has been asked yet.
	EntryProves() bool
	// EntryProven: EntryReady would be nil at once.
	EntryProven() bool
	// EntryUDPProven: the same of the connection that the UDP goes over, one of its own.
	EntryUDPProven() bool
	// EntryHeard: something of a flow has come from the server since then, its bytes or the answer to its opening.
	EntryHeard(since time.Time) bool
	// EntryAlive asks the server for an answer: an error where nothing at all comes while ctx lasts. A flow that waits
	// then waits on a dead connection, not for its destination. A server that answers and does not take the device is
	// alive, and the error is that EntryRefusal of its own.
	EntryAlive(ctx context.Context) error
	// EntryReset closes the outbound's connections: the next flow makes a new one.
	EntryReset()
}

// EntryRefusal is an error of a dial or of EntryReady after the server's own answer: it is there, and does not take the
// flow. whole: of this device, not of the flow's destination, so that the next flow would be refused too.
type EntryRefusal interface {
	error
	EntryRefused() (whole bool)
}

// EntryPolicy is a refusal that the entry's policy makes for the flow's destination (relay-entry-v1 §7.1): what the
// adaptive mode sends through the node. A refusal whose reason is not known is none.
type EntryPolicy interface {
	error
	EntryPolicy() bool
}

func IsEntryPolicy(err error) bool {
	var policy EntryPolicy
	return errors.As(err, &policy) && policy.EntryPolicy()
}

// IsEntryRefused: the entry answered, and does not take this device.
func IsEntryRefused(err error) bool {
	var refusal EntryRefusal
	return errors.As(err, &refusal) && refusal.EntryRefused()
}

// EntryPassing is a refusal of the entry's that ends by itself in seconds, worth asking again soon: the relay has not
// learnt the phone's new key from its node yet, or its own service restarts.
type EntryPassing interface {
	error
	EntryPassing() bool
}

func IsEntryPassing(err error) bool {
	var passing EntryPassing
	return errors.As(err, &passing) && passing.EntryPassing()
}

// EntryAnswer is a dial's error that is the answer to the flow, the destination's (refused, unreachable, silent) or
// the user's limit: another way to the destination is no answer to it.
type EntryAnswer interface {
	error
	EntryAnswered()
}

func IsEntryAnswer(err error) bool {
	var answer EntryAnswer
	return errors.As(err, &answer)
}

type answerRequiredKey struct{}

// ContextWithAnswerRequired asks an outbound to hold a dial until its server has answered, and never to hand the
// connection over before.
func ContextWithAnswerRequired(ctx context.Context) context.Context {
	return context.WithValue(ctx, (*answerRequiredKey)(nil), true)
}

func AnswerRequiredFromContext(ctx context.Context) bool {
	required, _ := ctx.Value((*answerRequiredKey)(nil)).(bool)
	return required
}
