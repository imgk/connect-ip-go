package connectip

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
)

// Extension capsules (a CorrectIP addition): capsules of types that
// connect-ip-go does not process itself, which the application sends and
// receives on the CONNECT-IP stream. A type is delivered only once it has
// been accepted (AcceptCapsules); capsules of other unknown types are
// skipped, as RFC 9297 requires.

// MaxCapsulePayload is the largest payload of an extension capsule, sent
// or received. A larger one received closes the connection.
const MaxCapsulePayload = 64 << 10

// Capsule is an extension capsule: its type and payload.
type Capsule struct {
	Type    http3.CapsuleType
	Payload []byte
}

// customCapsule is an extension capsule on the wire.
type customCapsule struct{ Capsule }

func (c *customCapsule) append(b []byte) []byte {
	b = quicvarint.Append(b, uint64(c.Type))
	b = quicvarint.Append(b, uint64(len(c.Payload)))
	return append(b, c.Payload...)
}

// datagramCapsuleType is RFC 9297's DATAGRAM capsule, handled by the HTTP
// layer.
const datagramCapsuleType http3.CapsuleType = 0

// builtinCapsuleType reports whether t is a type connect-ip-go or the HTTP
// layer processes itself.
func builtinCapsuleType(t http3.CapsuleType) bool {
	switch t {
	case datagramCapsuleType, capsuleTypeAddressAssign, capsuleTypeAddressRequest,
		capsuleTypeRouteAdvertisement, capsuleTypeDNSAssign, capsuleTypePREF64:
		return true
	}
	return false
}

// AcceptCapsules makes the connection deliver received capsules of these
// types to ReceiveCapsule instead of skipping them. Capsules that arrived
// before are skipped. The types connect-ip-go processes itself cannot be
// accepted.
func (c *Conn) AcceptCapsules(types ...http3.CapsuleType) error {
	for _, t := range types {
		if builtinCapsuleType(t) {
			return fmt.Errorf("connect-ip: capsule type %#x is processed by connect-ip-go", uint64(t))
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.acceptedCapsules == nil {
		c.acceptedCapsules = map[http3.CapsuleType]bool{}
	}
	for _, t := range types {
		c.acceptedCapsules[t] = true
	}
	return nil
}

// accepts reports whether received capsules of type t are delivered.
func (c *Conn) accepts(t http3.CapsuleType) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.acceptedCapsules[t]
}

// SendCapsule queues an extension capsule to the peer. Its type must not
// be one connect-ip-go processes, and its payload at most
// MaxCapsulePayload bytes. It returns once the capsule has been queued.
func (c *Conn) SendCapsule(capsule Capsule) error {
	if builtinCapsuleType(capsule.Type) {
		return fmt.Errorf("connect-ip: capsule type %#x is processed by connect-ip-go", uint64(capsule.Type))
	}
	if len(capsule.Payload) > MaxCapsulePayload {
		return fmt.Errorf("connect-ip: capsule payload of %d bytes, more than %d", len(capsule.Payload), MaxCapsulePayload)
	}
	return c.sendCapsule(&customCapsule{capsule})
}

// ReceiveCapsule waits for the next extension capsule of an accepted type
// from the peer. Call this method in a loop from one goroutine. Capsules
// that arrived before the connection closed are delivered first.
func (c *Conn) ReceiveCapsule(ctx context.Context) (Capsule, error) {
	select {
	case <-ctx.Done():
		return Capsule{}, ctx.Err()
	case capsule := <-c.customCapsules:
		return capsule, nil
	case <-c.ctx.Done():
		select {
		case capsule := <-c.customCapsules:
			return capsule, nil
		default:
			return Capsule{}, context.Cause(c.ctx)
		}
	}
}

// errCapsuleTooLarge is a received extension capsule over
// MaxCapsulePayload.
var errCapsuleTooLarge = errors.New("connect-ip: extension capsule too large")

// parseCustomCapsule reads an accepted extension capsule's payload of
// length bytes from r.
func parseCustomCapsule(t http3.CapsuleType, length int64, r io.Reader) (*customCapsule, error) {
	if length > MaxCapsulePayload {
		return nil, fmt.Errorf("%w: type %#x, %d bytes", errCapsuleTooLarge, uint64(t), length)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return &customCapsule{Capsule{Type: t, Payload: payload}}, nil
}
