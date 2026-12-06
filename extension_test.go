package connectip

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/quic-go/connect-ip-go/qlog"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/quic-go/quic-go/testutils/events"

	"github.com/stretchr/testify/require"
)

// testCapsuleType is a type in the range left to experiments.
const testCapsuleType http3.CapsuleType = 0x5a1d0c

func TestSendCapsule(t *testing.T) {
	written := make(chan []byte, 1)
	conn := newProxiedConn(&mockStream{written: written}, nil)
	t.Cleanup(func() { conn.Close() })

	payload := []byte("wireguard endpoint")
	require.NoError(t, conn.SendCapsule(Capsule{Type: testCapsuleType, Payload: payload}))
	payload[0] = 'X' // the capsule was serialized when it was queued

	var data []byte
	select {
	case data = <-written:
	case <-time.After(time.Second):
		t.Fatal("capsule not written")
	}
	typ, cr, err := http3.NewCapsuleParser(bytes.NewReader(data)).Next()
	require.NoError(t, err)
	require.Equal(t, testCapsuleType, typ)
	got, err := io.ReadAll(cr)
	require.NoError(t, err)
	require.Equal(t, []byte("wireguard endpoint"), got)
}

func TestSendCapsuleRefused(t *testing.T) {
	conn := newProxiedConn(&mockStream{written: make(chan []byte, 1)}, nil)
	t.Cleanup(func() { conn.Close() })

	for _, typ := range []http3.CapsuleType{datagramCapsuleType, capsuleTypeAddressAssign, capsuleTypeAddressRequest,
		capsuleTypeRouteAdvertisement, capsuleTypeDNSAssign, capsuleTypePREF64} {
		require.Error(t, conn.SendCapsule(Capsule{Type: typ}), "type %#x", uint64(typ))
		require.Error(t, conn.AcceptCapsules(typ), "type %#x", uint64(typ))
	}
	require.Error(t, conn.SendCapsule(Capsule{Type: testCapsuleType, Payload: make([]byte, MaxCapsulePayload+1)}))
	require.NoError(t, conn.SendCapsule(Capsule{Type: testCapsuleType, Payload: make([]byte, MaxCapsulePayload)}))
}

func TestReceiveCapsule(t *testing.T) {
	toRead := make(chan []byte, 4)
	conn := newProxiedConn(&mockStream{toRead: toRead}, nil)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.AcceptCapsules(testCapsuleType))

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	// an unknown type not accepted is skipped; the stream goes on
	toRead <- (&customCapsule{Capsule{Type: testCapsuleType + 1, Payload: []byte("skipped")}}).append(nil)
	toRead <- (&customCapsule{Capsule{Type: testCapsuleType, Payload: []byte("hello")}}).append(nil)
	toRead <- (&customCapsule{Capsule{Type: testCapsuleType}}).append(nil) // an empty payload
	got, err := conn.ReceiveCapsule(ctx)
	require.NoError(t, err)
	require.Equal(t, Capsule{Type: testCapsuleType, Payload: []byte("hello")}, got)
	got, err = conn.ReceiveCapsule(ctx)
	require.NoError(t, err)
	require.Equal(t, testCapsuleType, got.Type)
	require.Empty(t, got.Payload)

	// the built-in capsules are still processed
	prefixes := []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}
	toRead <- (&pref64Capsule{Prefixes: prefixes}).append(nil)
	received, err := conn.ReceivePREF64Configuration(ctx)
	require.NoError(t, err)
	require.Equal(t, prefixes, received)

	short, cancelShort := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelShort()
	_, err = conn.ReceiveCapsule(short)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestReceiveCapsuleNotAcceptedYet(t *testing.T) {
	toRead := make(chan []byte, 2)
	conn := newProxiedConn(&mockStream{toRead: toRead}, nil)
	t.Cleanup(func() { conn.Close() })

	// arrives before the type is accepted: skipped
	toRead <- (&customCapsule{Capsule{Type: testCapsuleType, Payload: []byte("early")}}).append(nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	// a built-in capsule after it shows that the early one was read
	toRead <- (&pref64Capsule{Prefixes: []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}}).append(nil)
	_, err := conn.ReceivePREF64Configuration(ctx)
	require.NoError(t, err)
	require.NoError(t, conn.AcceptCapsules(testCapsuleType))

	short, cancelShort := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancelShort()
	_, err = conn.ReceiveCapsule(short)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestReceiveCapsuleTooLarge(t *testing.T) {
	toRead := make(chan []byte, 1)
	conn := newProxiedConn(&mockStream{toRead: toRead, written: make(chan []byte, 1)}, nil)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.AcceptCapsules(testCapsuleType))

	toRead <- (&customCapsule{Capsule{Type: testCapsuleType, Payload: make([]byte, MaxCapsulePayload+1)}}).append(nil)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_, err := conn.ReceiveCapsule(ctx)
	require.Error(t, err)
	var closeErr *CloseError
	require.True(t, errors.As(err, &closeErr), "%v", err)
	require.ErrorIs(t, err, errCapsuleTooLarge)
}

func TestReceiveCapsuleAfterClose(t *testing.T) {
	toRead := make(chan []byte, 2)
	conn := newProxiedConn(&mockStream{toRead: toRead, written: make(chan []byte, 1)}, nil)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.AcceptCapsules(testCapsuleType))

	toRead <- (&customCapsule{Capsule{Type: testCapsuleType, Payload: []byte("last")}}).append(nil)
	close(toRead) // the peer ends the stream
	select {
	case <-conn.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("connection not closed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	got, err := conn.ReceiveCapsule(ctx)
	require.NoError(t, err)
	require.Equal(t, []byte("last"), got.Payload)
	_, err = conn.ReceiveCapsule(ctx)
	require.ErrorIs(t, err, context.Cause(conn.ctx))
}

func TestReceiveCapsuleQueueFull(t *testing.T) {
	toRead := make(chan []byte, maxQueuedCapsules+1)
	conn := newProxiedConn(&mockStream{toRead: toRead, written: make(chan []byte, 1)}, nil)
	t.Cleanup(func() { conn.Close() })
	require.NoError(t, conn.AcceptCapsules(testCapsuleType))

	// nobody receives: one more than the queue holds ends the connection
	for range maxQueuedCapsules + 1 {
		toRead <- (&customCapsule{Capsule{Type: testCapsuleType, Payload: []byte("x")}}).append(nil)
	}
	select {
	case <-conn.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("connection not closed")
	}
	require.ErrorContains(t, context.Cause(conn.ctx), "extension capsule queue full")
}

// TestExtensionCapsulesEndToEnd: over a real CONNECT-IP connection, each
// side sends an extension capsule the other accepted; qlog records each
// as an unknown capsule with its type, created on one side and parsed on
// the other.
func TestExtensionCapsulesEndToEnd(t *testing.T) {
	var clientEvents, serverEvents events.Recorder
	client, server := setupConnsWithTracers(t,
		func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
			return &events.Trace{Recorder: &clientEvents}
		},
		func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
			return &events.Trace{Recorder: &serverEvents}
		},
	)
	require.NoError(t, client.AcceptCapsules(testCapsuleType))
	require.NoError(t, server.AcceptCapsules(testCapsuleType))

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	require.NoError(t, client.SendCapsule(Capsule{Type: testCapsuleType, Payload: []byte("from the client")}))
	got, err := server.ReceiveCapsule(ctx)
	require.NoError(t, err)
	require.Equal(t, []byte("from the client"), got.Payload)
	require.NoError(t, server.SendCapsule(Capsule{Type: testCapsuleType, Payload: []byte("from the server")}))
	got, err = client.ReceiveCapsule(ctx)
	require.NoError(t, err)
	require.Equal(t, []byte("from the server"), got.Payload)

	// type 0x5a1d0c is a 4-byte varint, the length 1 byte, the payload 15
	unknown := qlog.Capsule{Capsule: qlog.UnknownCapsule{Type: uint64(testCapsuleType), Raw: qlog.RawInfo{Length: 20, PayloadLength: 15}}}
	require.Equal(t, []qlogwriter.Event{qlog.CapsuleCreated{Capsule: unknown}}, clientEvents.Events(qlog.CapsuleCreated{}))
	require.Equal(t, []qlogwriter.Event{qlog.CapsuleParsed{Capsule: unknown}}, serverEvents.Events(qlog.CapsuleParsed{}))
	require.Equal(t, []qlogwriter.Event{qlog.CapsuleCreated{Capsule: unknown}}, serverEvents.Events(qlog.CapsuleCreated{}))
	require.Equal(t, []qlogwriter.Event{qlog.CapsuleParsed{Capsule: unknown}}, clientEvents.Events(qlog.CapsuleParsed{}))
}
