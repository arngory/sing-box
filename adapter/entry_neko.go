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
	// EntryProven: EntryReady would be nil at once.
	EntryProven() bool
	// EntryHeard: something of a flow has come from the server since then, its bytes or the answer to its opening.
	EntryHeard(since time.Time) bool
	// EntryAlive asks the server for an answer: an error where nothing at all comes while ctx lasts. A flow that waits
	// then waits on a dead connection, not for its destination.
	EntryAlive(ctx context.Context) error
	// EntryReset closes the outbound's connections: the next flow makes a new one.
	EntryReset()
}

// EntryRefusal is an error of a dial or of EntryReady after the server's own answer: it is there, and does not take the
// flow. whole: of this device, not of the
// flow's destination, so that the next flow would be refused too.
type EntryRefusal interface {
	error
	EntryRefused() (whole bool)
}

// EntryUnknown is an error of EntryReady where the relay does not know the phone's key: it learns a new one from its node
// some seconds after the registration, so it is worth asking again soon.
type EntryUnknown interface {
	error
	EntryUnknown() bool
}

func IsEntryUnknown(err error) bool {
	var unknown EntryUnknown
	return errors.As(err, &unknown) && unknown.EntryUnknown()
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
