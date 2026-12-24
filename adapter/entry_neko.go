package adapter

import (
	"context"
	"errors"
)

// A relay's own entry (raycontrol relay-entry-v1 §14) and the outbound that goes over from it to the node (neko,
// protocol/group.Relay): what the one says of itself to the other.

// EntryOutbound is an outbound whose server can be asked before a flow whether it takes this device now.
type EntryOutbound interface {
	Outbound
	// EntryReady is nil where the server answers and holds the device for proven, or asks for no proof.
	EntryReady(ctx context.Context) error
}

// EntryRefusal is a dial's error that is the server's own refusal of the flow. whole: of this device, not of the
// flow's destination, so that the next flow would be refused too.
type EntryRefusal interface {
	error
	EntryRefused() (whole bool)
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
