//go:build with_naive_outbound

package naive

import "time"

// HalfCloseLinger is how long a stream whose app ended its side (the app's FIN, carried as the stream's half-close:
// cronet-go's CloseWrite) may stay with nothing coming from the node: after that the stream is reset. The time runs
// only while the copy waits on the stream for the node's bytes (cronet-go's Read): an app slow to take the answer
// (frozen in the background, a player with its buffer full) holds the copy back, and that is not the node's silence;
// what the node sent meanwhile waits in the library's buffers. Any byte from the node starts the time again, so an
// answer that keeps coming, however slowly, is never cut; a stream that was never half-closed is not touched.
//
// Without it a destination that takes the FIN and neither answers nor closes would keep the stream for as long as it
// liked. A stream kept is one of the user's connections at the node (its limit), one of the HTTP/2 session's
// MAX_CONCURRENT_STREAMS, and the session itself, which does not go idle while a stream is open (close_idle here,
// the node's own idle close). 120 s is conntrack's nf_conntrack_tcp_timeout_fin_wait: how long the kernel's own
// tracking of connections keeps a TCP connection half-closed and silent before it forgets it, so past it a NAT on
// the way would have dropped such a connection anyway. The node has the same bound on its side from raycontrol
// v0.37.3.
const HalfCloseLinger = 120 * time.Second

// halfCloseLinger is HalfCloseLinger: a variable for the tests, which do not wait two minutes.
var halfCloseLinger = HalfCloseLinger
