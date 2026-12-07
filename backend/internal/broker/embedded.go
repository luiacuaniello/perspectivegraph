package broker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

// readyWithin bounds how long Embedded waits for the server it started.
const readyWithin = 30 * time.Second

// Embedded runs the event bus inside this process: a NATS server with JetStream, keeping
// its store in dir, and the broker connected to it in memory. Nothing listens on a port,
// so there is no address to protect and no credential to set; Options' TLS, User and
// Password are not used.
//
// dir must outlive the process. JetStream keeps there the events accepted and not yet
// applied, the dead letters and the merge gate's batch records, and an event the ingest
// endpoint accepted before a restart is applied after it only if dir is still there.
//
// It is for a deployment of one process. Replicas cannot share an embedded bus: each would
// apply only what it was sent, and a merge gate would wait for a batch another replica
// holds. Several replicas need a NATS server of their own, and Connect.
func Embedded(ctx context.Context, dir, stream, subject string, o Options) (*Broker, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("embedded NATS store: %w", err)
	}
	logs := &serverLog{}
	ns, err := server.NewServer(&server.Options{
		ServerName: "perspectivegraph",
		DontListen: true,
		JetStream:  true,
		StoreDir:   dir,
		NoSigs:     true, // the process handles its own signals, and closes the broker
	})
	if err != nil {
		return nil, fmt.Errorf("embedded NATS: %w", err)
	}
	ns.SetLoggerV2(logs, false, false, false)
	ns.Start()
	// What stops the server - a store JetStream cannot open, say - is logged as fatal, and
	// Start returns all the same, leaving a server that would fail every publish. Nor does
	// JetStreamEnabled say so: it is true from before JetStream opens its store.
	if reason := logs.fatal(); reason != "" {
		ns.Shutdown()
		return nil, fmt.Errorf("embedded NATS did not start in %s: %s", dir, reason)
	}
	if !ns.ReadyForConnections(readyWithin) {
		ns.Shutdown()
		return nil, fmt.Errorf("embedded NATS: not ready within %s", readyWithin)
	}

	b := newBroker(stream, subject, o)
	b.ns = ns
	o.TLS, o.User, o.Password = TLSConfig{}, "", ""
	nc, err := nats.Connect("", append(b.connectOptions(o), nats.InProcessServer(ns))...)
	if err != nil {
		ns.Shutdown()
		return nil, fmt.Errorf("embedded NATS connect: %w", err)
	}
	// Only Close stops the server. Should it stop on its own, the connection would try to
	// reconnect to it for ever and the process would ingest nothing, so it is reported the
	// way a connection closed for good is.
	go func() {
		ns.WaitForShutdown()
		if !b.closing.Load() && o.OnClosed != nil {
			o.OnClosed(errors.New("nats: the embedded server stopped"))
		}
	}()
	slog.Info("event bus: NATS inside this process", "store", dir)
	return b.finishConnect(ctx, nc, stream)
}

// stopServer stops the embedded server, if there is one, once the connection has closed:
// Drain returns at once and finishes in the background, and the acks it flushes need the
// server to land.
func (b *Broker) stopServer() {
	if b.ns == nil {
		return
	}
	for deadline := time.Now().Add(nats.DefaultDrainTimeout); b.nc != nil && !b.nc.IsClosed() && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	b.ns.Shutdown()
	b.ns.WaitForShutdown()
}

// serverLog hands the embedded server's log to slog. Its notices - a banner at startup, a
// line for every stream it opens - describe the server's internals and are debug here. A
// fatal is kept for Embedded to return.
type serverLog struct{ lastFatal atomic.Pointer[string] }

func (l *serverLog) Noticef(format string, v ...any) {
	slog.Debug("embedded NATS", "log", fmt.Sprintf(format, v...))
}

func (l *serverLog) Warnf(format string, v ...any) {
	slog.Warn("embedded NATS", "log", fmt.Sprintf(format, v...))
}

func (l *serverLog) Errorf(format string, v ...any) {
	slog.Error("embedded NATS", "log", fmt.Sprintf(format, v...))
}

func (l *serverLog) Fatalf(format string, v ...any) {
	msg := fmt.Sprintf(format, v...)
	l.lastFatal.Store(&msg)
	slog.Error("embedded NATS", "log", msg)
}

func (l *serverLog) Debugf(string, ...any) {}
func (l *serverLog) Tracef(string, ...any) {}

// fatal is the last fatal the server logged, or "".
func (l *serverLog) fatal() string {
	if m := l.lastFatal.Load(); m != nil {
		return *m
	}
	return ""
}
