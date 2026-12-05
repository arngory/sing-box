package direct

import (
	"context"
	"net"
	"os"
	"slices"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/process"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/udpnat2"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.DirectInboundOptions](registry, C.TypeDirect, NewInbound)
}

type Inbound struct {
	inbound.Adapter
	ctx                 context.Context
	router              adapter.ConnectionRouterEx
	logger              log.ContextLogger
	listener            *listener.Listener
	udpNat              *udpnat.Service
	overrideOption      int
	overrideDestination M.Socksaddr
	// owners (Niko, owner_user_id): the local users whose TCP connections the inbound takes; none: anyone's
	owners []uint32
	// refusedAt: when a refusal was last written to the log as a warning, in nanoseconds
	refusedAt atomic.Int64
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.DirectInboundOptions) (adapter.Inbound, error) {
	options.UDPFragmentDefault = true
	inbound := &Inbound{
		Adapter: inbound.NewAdapter(C.TypeDirect, tag),
		ctx:     ctx,
		router:  router,
		logger:  logger,
	}
	if options.OverrideAddress != "" && options.OverridePort != 0 {
		inbound.overrideOption = 1
		inbound.overrideDestination = M.ParseSocksaddrHostPort(options.OverrideAddress, options.OverridePort)
	} else if options.OverrideAddress != "" {
		inbound.overrideOption = 2
		inbound.overrideDestination = M.ParseSocksaddrHostPort(options.OverrideAddress, options.OverridePort)
	} else if options.OverridePort != 0 {
		inbound.overrideOption = 3
		inbound.overrideDestination = M.Socksaddr{Port: options.OverridePort}
	}
	if len(options.OwnerUserID) > 0 {
		if !process.TCPOwnerSupported {
			return nil, E.New("owner_user_id is only supported on Linux")
		}
		// said here, so that no config has a UDP listener someone believes to be its owner's
		if slices.Contains(options.Network.Build(), N.NetworkUDP) {
			return nil, E.New("owner_user_id is for a TCP inbound alone (network: tcp): nothing tells whose a UDP datagram is, any local user can send one")
		}
		// the kernel is asked about the sockets of the namespace this process is in: a listener in another one
		// would be answered about the wrong sockets
		if options.NetNs != "" {
			return nil, E.New("owner_user_id is not for a listener in another network namespace (netns): the sockets are looked up in this one")
		}
		// in a user namespace every user with no mapping reads as the kernel's overflow user: to keep an inbound
		// to that one would be to open it to all of them
		if overflow := process.OverflowUID(); slices.Contains(options.OwnerUserID, overflow) {
			return nil, E.New("owner_user_id ", overflow, " is the kernel's overflow user, which every user without a mapping in this user namespace reads as: not an owner")
		}
		inbound.owners = options.OwnerUserID
	}
	var udpTimeout time.Duration
	if options.UDPTimeout != 0 {
		udpTimeout = time.Duration(options.UDPTimeout)
	} else {
		udpTimeout = C.UDPTimeout
	}
	inbound.udpNat = udpnat.New(inbound, inbound.preparePacketConnection, udpTimeout, false)
	// what the listener accepts of an inbound with owners comes in by ownedAccept; NewConnection is everyone
	// else's way in, and refuses there
	var accepted adapter.ConnectionHandler = inbound
	if len(inbound.owners) > 0 {
		accepted = (*ownedAccept)(inbound)
	}
	inbound.listener = listener.New(listener.Options{
		Context:           ctx,
		Logger:            logger,
		Network:           options.Network.Build(),
		Listen:            options.ListenOptions,
		ConnectionHandler: accepted,
		PacketHandler:     inbound,
	})
	return inbound, nil
}

func (i *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	err := i.listener.Start()
	if err != nil {
		return err
	}
	scope.Add(i.listener.Close)
	return nil
}

func (i *Inbound) InterfaceUpdated(ctx context.Context) {
	i.udpNat.Purge()
}

func (i *Inbound) NewPacket(buffer *buf.Buffer, source M.Socksaddr) {
	i.udpNat.NewPacket([][]byte{buffer.Bytes()}, source, i.listener.UDPAddr(), nil)
}

func (i *Inbound) NewPacketBatch(buffers []*buf.Buffer, sources []M.Socksaddr) {
	i.udpNat.NewPacketBatch(buffers, sources, i.listener.UDPAddr(), nil)
}

// ownedAccept (Niko, owner_user_id) is the inbound as its own TCP listener sees it: the one way in for a connection
// of an inbound with owners. The listener hands over what it accepted, as it accepted it, and the owner is looked up
// by that socket's own addresses; a connection that comes any other way (another inbound's detour, whoever calls
// NewConnection) has addresses nobody vouches for, and Inbound.NewConnection refuses it.
type ownedAccept Inbound

func (a *ownedAccept) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	i := (*Inbound)(a)
	err := i.refused(conn, metadata)
	if err != nil {
		i.refuse(ctx, conn, onClose, err)
		return
	}
	i.newConnection(ctx, conn, metadata, onClose)
}

// refused (Niko, owner_user_id): why a connection the listener accepted is not taken: it is no TCP socket of the
// listener's, or the socket it came out of, found by the connection's own addresses, is not one of the inbound's
// users', or is not found (process.TCPOwner).
func (i *Inbound) refused(conn net.Conn, metadata adapter.InboundContext) error {
	if _, accepted := conn.(*net.TCPConn); !accepted || metadata.LastInbound != "" {
		return E.New("not a connection this inbound's listener accepted")
	}
	source := M.AddrPortFromNet(conn.RemoteAddr())
	uid, err := process.TCPOwner(source, M.AddrPortFromNet(conn.LocalAddr()))
	if err != nil {
		return E.Cause(err, "find the user of ", source)
	}
	if !slices.Contains(i.owners, uid) {
		return E.New("the user ", uid, " of ", source, " is not this inbound's")
	}
	return nil
}

// refuse closes a refused connection and says so: a warning once a second, so that whoever is refused cannot fill
// the log.
func (i *Inbound) refuse(ctx context.Context, conn net.Conn, onClose N.CloseHandlerFunc, err error) {
	now := time.Now().UnixNano()
	last := i.refusedAt.Load()
	if now-last >= int64(time.Second) && i.refusedAt.CompareAndSwap(last, now) {
		i.logger.WarnContext(ctx, "refused a connection: ", err)
	} else {
		i.logger.DebugContext(ctx, "refused a connection: ", err)
	}
	N.CloseOnHandshakeFailure(conn, onClose, err)
}

func (i *Inbound) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	if len(i.owners) > 0 {
		// not the listener's: a detour from another inbound, an injected connection
		i.refuse(ctx, conn, onClose, E.New("an inbound with owner_user_id takes only what its own listener accepts"))
		return
	}
	i.newConnection(ctx, conn, metadata, onClose)
}

func (i *Inbound) newConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	metadata.Inbound = i.Tag()
	metadata.InboundType = i.Type()
	destination := metadata.OriginDestination
	switch i.overrideOption {
	case 1:
		destination = i.overrideDestination
	case 2:
		destination.Addr = i.overrideDestination.Addr
	case 3:
		destination.Port = i.overrideDestination.Port
	}
	metadata.Destination = destination
	if i.overrideOption != 0 {
		i.logger.InfoContext(ctx, "inbound connection to ", metadata.Destination)
	}
	i.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (i *Inbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	i.logger.InfoContext(ctx, "inbound packet connection from ", source)
	var metadata adapter.InboundContext
	metadata.Inbound = i.Tag()
	metadata.InboundType = i.Type()
	//nolint:staticcheck
	metadata.InboundDetour = i.listener.ListenOptions().Detour
	//nolint:staticcheck
	metadata.Source = source
	// A datagram's source address proves nothing (it can be forged): where the listener is bound to loopback every
	// datagram came from this machine, and the first one's source is the wire's address (refuse_self_remote_inbounds);
	// bound to anything else, no Peer is known and the client counts as a remote one
	if i.listener.UDPAddr().Addr.Unmap().IsLoopback() {
		metadata.Peer = source
	}
	destination = i.listener.UDPAddr()
	switch i.overrideOption {
	case 1:
		destination = i.overrideDestination
	case 2:
		destination.Addr = i.overrideDestination.Addr
	case 3:
		destination.Port = i.overrideDestination.Port
	default:
	}
	i.logger.InfoContext(ctx, "inbound packet connection to ", destination)
	metadata.Destination = destination
	if i.overrideOption != 0 {
		conn = bufio.NewDestinationNATPacketConn(bufio.NewNetPacketConn(conn), i.listener.UDPAddr(), destination)
	}
	i.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (i *Inbound) preparePacketConnection(source M.Socksaddr, destination M.Socksaddr, userData any) (bool, context.Context, N.PacketWriter, N.CloseHandlerFunc) {
	return true, log.ContextWithNewID(i.ctx), &directPacketWriter{i.listener.PacketWriter(), source}, nil
}

type directPacketWriter struct {
	writer N.PacketWriter
	source M.Socksaddr
}

func (w *directPacketWriter) WritePacket(buffer *buf.Buffer, addr M.Socksaddr) error {
	return w.writer.WritePacket(buffer, w.source)
}

func (w *directPacketWriter) CreatePacketBatchWriter() (N.PacketBatchWriter, bool) {
	writer, created := bufio.CreatePacketBatchWriter(w.writer)
	if !created {
		return nil, false
	}
	return &directPacketBatchWriter{
		writer: writer,
		source: w.source,
	}, true
}

type directPacketBatchWriter struct {
	writer N.PacketBatchWriter
	source M.Socksaddr
}

func (w *directPacketBatchWriter) WritePacketBatch(buffers []*buf.Buffer, destinations []M.Socksaddr) error {
	if len(buffers) == 0 || len(buffers) != len(destinations) {
		buf.ReleaseMulti(buffers)
		return os.ErrInvalid
	}
	sources := make([]M.Socksaddr, len(destinations))
	for index := range sources {
		sources[index] = w.source
	}
	return w.writer.WritePacketBatch(buffers, sources)
}
