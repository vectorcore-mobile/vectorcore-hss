package avputil

import (
	"fmt"
	"runtime/debug"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// PanicError reports a recovered panic, with the stack where it happened.
type PanicError struct {
	Value any
	Stack []byte
}

func (e *PanicError) Error() string { return fmt.Sprintf("panic: %v\n%s", e.Value, e.Stack) }

// NewPanicError must be called in the deferred function that recovered v.
func NewPanicError(v any) *PanicError { return &PanicError{Value: v, Stack: debug.Stack()} }

// CallHandler runs f. If f panics, the request is answered with
// DIAMETER_UNABLE_TO_COMPLY and the panic is returned as a *PanicError.
// Unrecovered, it would reach go-diameter, which closes the connection: one
// bad request would cut off every peer behind a DRA.
func CallHandler(conn diam.Conn, req *diam.Message, originHost, originRealm string, f HandlerFunc) (ans *diam.Message, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = NewPanicError(v)
			ans = UnableToComplyAnswer(req, originHost, originRealm)
		}
	}()
	return f(conn, req)
}

// UnableToComplyAnswer answers req with DIAMETER_UNABLE_TO_COMPLY, RFC 6733
// §7.1.5: "returned when a request is rejected for unspecified reasons".
// RFC 6733 §6.2: "If the Session-Id is present in the request, it MUST be
// included in the answer", and "Any Proxy-Info AVPs in the request MUST be
// added to the answer message, in the same order".
func UnableToComplyAnswer(req *diam.Message, originHost, originRealm string) *diam.Message {
	var sessionID datatype.UTF8String
	if a, err := req.FindAVP(avp.SessionID, 0); err == nil && a != nil {
		if s, ok := a.Data.(datatype.UTF8String); ok {
			sessionID = s
		}
	}
	ans := ConstructBaseFailureAnswer(req, sessionID, originHost, originRealm, diam.UnableToComply)
	for _, a := range req.AVP {
		if a.Code == avp.ProxyInfo && a.VendorID == 0 {
			ans.AddAVP(a)
		}
	}
	return ans
}
