package cbpstream

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"net"
	"testing"
	"time"

	"github.com/ersonw/mosdns-v4/pkg/cbp"
	"github.com/quic-go/quic-go"
)

// The node advertises its own address before the operator's UDP forward. A
// client that just walks the list stops on the first handshake, so the ranked
// dial has to pick the responsive address even when it is listed second, and
// report it back through DataEndpoint.
func TestDataPlaneDialsRankedAddress(t *testing.T) {
	cert := streamTestCertificate(t)
	controlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer controlLn.Close()
	controlTLS := tls.NewListener(controlLn, &tls.Config{Certificates: []tls.Certificate{cert}})

	dataLn, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{cbp.ALPNData},
	}, &quic.Config{EnableDatagrams: true, MaxIncomingStreams: 8, MaxIncomingUniStreams: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer dataLn.Close()

	good := dataLn.Addr().String()
	dead := "10.255.255.1:8443" // unrouted: no ICMP answer, no QUIC
	dataToken := base64.RawURLEncoding.EncodeToString([]byte("rank-token"))
	bind := make(chan struct{}, 1)

	go func() {
		conn, err := controlTLS.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = cbp.WriteControlFrame(conn, cbp.Envelope{
			Type: "HELLO_ACK",
			Payload: mustStreamPayload(t, map[string]any{
				"nonce": base64.RawURLEncoding.EncodeToString([]byte("rank-test")), "version": 1, "auth_required": true,
			}),
		})
		if env, err := cbp.ReadControlFrame(conn); err != nil || env.Type != "AUTH" {
			return
		}
		_ = cbp.WriteControlFrame(conn, cbp.Envelope{
			Type: "SESSION_READY",
			Payload: mustStreamPayload(t, map[string]any{
				"session_id":     7,
				"data_addr":      good,
				"data_addresses": []string{dead, good},
				"data_token":     dataToken,
				"data_streams":   true,
				"expires_at":     time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			}),
		})
		<-time.After(3 * time.Second)
	}()

	go func() {
		conn, err := dataLn.Accept(context.Background())
		if err != nil {
			return
		}
		if _, err := conn.ReceiveMessage(); err != nil {
			return
		}
		select {
		case bind <- struct{}{}:
		default:
		}
		<-time.After(2 * time.Second)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client, err := Dial(ctx, Config{
		ControlAddr:    controlLn.Addr().String(),
		Token:          "rank-token",
		DeviceID:       "rank-device",
		PrivateKey:     privateKey,
		TLSConfig:      &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13},
		UseDataStreams: true,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()

	select {
	case <-bind:
	case <-ctx.Done():
		t.Fatalf("data bind never arrived on %s", good)
	}

	addr, rtt := client.DataEndpoint()
	if addr != good {
		t.Fatalf("want data plane on %s, got %s", good, addr)
	}
	if rtt <= 0 {
		t.Fatalf("want measured rtt for %s, got %v", good, rtt)
	}
	if !client.DataStreamsAvailable() {
		t.Fatalf("data streams should be available after ranked dial")
	}
}
