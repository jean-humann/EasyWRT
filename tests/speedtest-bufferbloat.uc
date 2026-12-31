// ucode -L "$PWD/overlay/usr/share/ucode/*.uc" tests/speedtest-bufferbloat.uc
import { now, latency_stats, load_latency, probe_tick, probe_ready, probe_close, PROBE_TMO } from 'cortex.speedtest';

// median is robust to an outlier
assert(latency_stats([ 30, 10, 20 ]).latency == 20, 'odd median');
assert(latency_stats([ 10, 30, 20, 40 ]).latency == 25, 'even median');
assert(load_latency({ rtts: [ 10, 12, 14, 900 ], dead: false }) == 13, 'outlier does not move loaded median');
assert(load_latency({ rtts: [ 10, 20, 30 ], dead: false }) == 20, 'loaded median');

// too few or failed probes are not measured, never zero
assert(load_latency({ rtts: [], dead: false }) == null, 'no probes');
assert(load_latency({ rtts: [ 10, 20 ], dead: false }) == null, 'too few probes');

function fake(q) {
	return { q: q, sent: 0, closed: false,
		send(d) { this.sent++; return length(d); },
		recv(n, flags) { const d = this.q; this.q = null; return d; },
		close() { this.closed = true; } };
}

assert(load_latency(null) == null, 'no probe connection');
assert(load_latency({ rtts: [ 10, 11, 12 ], dead: true }) == null, 'fast early probes before a timeout are not a good result');

// one PING in flight, then PONG records a round trip
let sock = fake(null);
let p = { sock: sock, buf: '', sent: 0, next: 0, rtts: [], dead: false };
probe_tick(p);
assert(sock.sent == 1 && p.sent > 0, 'probe sends PING');
p.sent = now() - 20;
sock.q = 'PONG 1\n';
probe_ready(p);
assert(length(p.rtts) == 1 && p.rtts[0] >= 20 && p.sent == 0, 'PONG records rtt');

// a probe that waits too long fails and stops
p.sent = now() - PROBE_TMO - 1;
probe_tick(p);
assert(p.dead, 'probe times out');
probe_tick(p);
assert(sock.sent == 1, 'dead probe sends nothing');

// a PONG that arrives after the limit fails the probe instead of counting
sock = fake('PONG 1\n');
p = { sock: sock, buf: '', sent: now() - PROBE_TMO - 1, next: 0, rtts: [], dead: false };
probe_ready(p);
assert(p.dead && !length(p.rtts), 'late PONG is a failed probe');

// a server that never stops sending cannot hold the loop
let reads = 0;
sock = fake(null);
sock.recv = function(n, flags) { if (++reads > 1000) die('unbounded read'); return 'x'; };
p = { sock: sock, buf: '', sent: 0, next: 0, rtts: [], dead: false };
probe_ready(p);
assert(reads == 16 && !p.dead, 'reads per call are bounded');

// EOF fails the probe
sock = fake('');
p = { sock: sock, buf: '', sent: 0, next: 0, rtts: [], dead: false };
probe_ready(p);
assert(p.dead, 'EOF stops probe');

// close always releases the socket, including cancel twice
sock = fake(null);
p = { sock: sock, buf: '', sent: 0, next: 0, rtts: [], dead: false };
probe_close(p);
assert(sock.closed && p.sock == null && p.dead, 'close releases socket');
probe_close(p);
probe_close(null);
assert(p.sock == null && p.dead, 'close is safe to repeat');

print('Speedtest bufferbloat fixtures passed\n');
