package cbpstream

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// defaultRankTimeout bounds one ICMP round trip per candidate. The node
// advertises its own interface addresses plus every operator supplied UDP
// forward, so a handful of candidates is normal and a short probe is enough:
// anything slower than a second is not the low-latency path we are looking for.
const defaultRankTimeout = time.Second

type dataProbe struct {
	address string
	rtt     time.Duration
	ok      bool
}

func icmpLatency(ctx context.Context, address string, timeout time.Duration) (time.Duration, error) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(address))
	if err != nil {
		host = strings.TrimSpace(address)
	}
	ipaddr, err := net.ResolveIPAddr("ip", host)
	if err != nil {
		return 0, err
	}
	network, listen, rawNetwork, protocol := "udp4", "0.0.0.0", "ip4:icmp", 1
	var echoType, replyType icmp.Type = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	if ipaddr.IP.To4() == nil {
		network, listen, rawNetwork, protocol = "udp6", "::", "ip6:ipv6-icmp", 58
		echoType, replyType = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	}
	conn, raw, err := openICMP(network, listen, rawNetwork)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetReadDeadline(deadline)
	id := int(uint16(time.Now().UnixNano()))
	message := icmp.Message{
		Type: echoType,
		Code: 0,
		Body: &icmp.Echo{ID: id, Seq: 1, Data: []byte("mosdns-cbp-data")},
	}
	payload, err := message.Marshal(nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	if raw {
		// A raw socket address is a plain IP, not a UDP endpoint.
		if _, err := conn.WriteTo(payload, &net.IPAddr{IP: ipaddr.IP, Zone: ipaddr.Zone}); err != nil {
			return 0, err
		}
	} else if _, err := conn.WriteTo(payload, &net.UDPAddr{IP: ipaddr.IP, Zone: ipaddr.Zone}); err != nil {
		return 0, err
	}
	for {
		buffer := make([]byte, 1500)
		n, from, err := conn.ReadFrom(buffer)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, err
		}
		// The socket is unconnected, so a router or a neighbouring probe can
		// answer with a matching id/seq. Only the probed host counts.
		peer, ok := addrIP(from)
		if !ok || !peer.Equal(ipaddr.IP) {
			continue
		}
		parsed, err := icmp.ParseMessage(protocol, buffer[:n])
		if err != nil || parsed.Type != replyType {
			continue
		}
		echo, ok := parsed.Body.(*icmp.Echo)
		if !ok || echo.ID != id || echo.Seq != 1 {
			continue
		}
		return time.Since(start), nil
	}
}

// openICMP opens an ICMP echo socket. The unprivileged ping socket is tried
// first; VyOS ships net.ipv4.ping_group_range = "1 0", which denies it even to
// root, so the raw socket is the path that actually works there. Raw needs
// CAP_NET_RAW, which mosdns holds for its TUN/nft data plane.
func openICMP(network, listen, rawNetwork string) (*icmp.PacketConn, bool, error) {
	if conn, err := icmp.ListenPacket(network, listen); err == nil {
		return conn, false, nil
	}
	conn, err := icmp.ListenPacket(rawNetwork, listen)
	if err != nil {
		return nil, false, err
	}
	return conn, true, nil
}

func addrIP(from net.Addr) (net.IP, bool) {
	switch peer := from.(type) {
	case *net.UDPAddr:
		return peer.IP, true
	case *net.IPAddr:
		return peer.IP, true
	default:
		return nil, false
	}
}

// rankDataAddresses orders the node's data candidates by ICMP latency, the
// same way the desktop client does. Without it the first advertised address
// always wins - and a node advertises its own public interface before the
// operator's UDP forward, so a relay that answers in 26ms loses to a direct
// overseas hop that answers in 200ms. QUIC reachability is still proven by the
// dial itself: an address that answers ICMP but drops the QUIC port is skipped
// by the caller and the next candidate is tried.
func rankDataAddresses(ctx context.Context, addresses []string, timeout time.Duration) ([]string, map[string]time.Duration) {
	return rankWithProbe(ctx, addresses, timeout, icmpLatency)
}

// latencyProbe measures one candidate; tests replace it to keep the ordering
// logic independent from the network.
type latencyProbe func(ctx context.Context, address string, timeout time.Duration) (time.Duration, error)

func rankWithProbe(ctx context.Context, addresses []string, timeout time.Duration, probe latencyProbe) ([]string, map[string]time.Duration) {
	rrts := make(map[string]time.Duration, len(addresses))
	if len(addresses) < 2 {
		return addresses, rrts
	}
	if timeout <= 0 || timeout > defaultRankTimeout {
		timeout = defaultRankTimeout
	}
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	results := make([]dataProbe, len(addresses))
	var wg sync.WaitGroup
	wg.Add(len(addresses))
	for i, address := range addresses {
		go func(i int, address string) {
			defer wg.Done()
			rtt, err := probe(probeCtx, address, timeout)
			if err != nil || rtt <= 0 {
				results[i] = dataProbe{address: address}
				return
			}
			results[i] = dataProbe{address: address, rtt: rtt, ok: true}
		}(i, address)
	}
	wg.Wait()
	ranked := make([]dataProbe, 0, len(addresses))
	for _, result := range results {
		if result.ok {
			ranked = append(ranked, result)
			rrts[result.address] = result.rtt
		}
	}
	sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].rtt < ranked[j].rtt })
	ordered := make([]string, 0, len(addresses))
	seen := make(map[string]struct{}, len(addresses))
	for _, result := range ranked {
		ordered = append(ordered, result.address)
		seen[result.address] = struct{}{}
	}
	// Unresponsive candidates stay at the end as failover paths; ICMP may be
	// filtered while the QUIC port is open.
	for _, address := range addresses {
		if _, ok := seen[address]; ok {
			continue
		}
		ordered = append(ordered, address)
	}
	return ordered, rrts
}
