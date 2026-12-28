package broker

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/luiacuaniello/perspectivegraph/internal/atomicfile"
	"github.com/luiacuaniello/perspectivegraph/internal/metrics"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
)

// readyWithin bounds how long Embedded waits for the server it started.
const readyWithin = 30 * time.Second

// storeCheck is how often the embedded server is asked whether it still writes to its store.
// A variable, so that the test of it does not wait.
var storeCheck = 30 * time.Second

// storeRoom is what the store's disk must take before a new start is worth it: with less,
// the next large reports would fill it again.
const storeRoom = 16 << 20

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
	full := takesWrites(dir)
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
		if full != nil { // of a full disk the server says that its directory is not writable
			return nil, fmt.Errorf("embedded NATS did not start in %s: the disk is full or cannot be written: %w", dir, full)
		}
		return nil, fmt.Errorf("embedded NATS did not start in %s: %s", dir, reason)
	}
	if !ns.ReadyForConnections(readyWithin) {
		ns.Shutdown()
		return nil, fmt.Errorf("embedded NATS: not ready within %s", readyWithin)
	}

	b := newBroker(stream, subject, o)
	b.ns = ns
	if full != nil {
		b.sayFull(dir, full)
	}
	o.TLS, o.User, o.Password = TLSConfig{}, "", ""
	nc, err := nats.Connect("", append(b.connectOptions(o), nats.InProcessServer(ns))...)
	if err != nil {
		ns.Shutdown()
		return nil, fmt.Errorf("embedded NATS connect: %w", err)
	}
	// Only Close stops the server. Should it stop on its own, the connection would try to
	// reconnect to it for ever and the process would ingest nothing, so it is reported the
	// way a connection closed for good is. So is a store it has given up.
	stopped := make(chan struct{})
	go func() {
		ns.WaitForShutdown()
		close(stopped)
		if !b.closing.Load() && o.OnClosed != nil {
			o.OnClosed(errors.New("nats: the embedded server stopped"))
		}
	}()
	slog.Info("event bus: NATS inside this process", "store", dir)
	if _, err := b.finishConnect(ctx, nc, stream); err != nil {
		return nil, err
	}
	go b.watchStore(dir, storeCheck, stopped, o.OnClosed)
	return b, nil
}

// watchStore looks once in every whether the embedded server has given up its store, and
// reports it as a connection closed for good is reported. After one write its disk refuses -
// a full disk, most often - JetStream refuses every later event of the stream for as long as
// it runs, also once there is room again, and the connection stays up all the while: every
// report was answered 502 until someone restarted the process.
func (b *Broker) watchStore(dir string, every time.Duration, stopped <-chan struct{}, onClosed func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stopped:
			return
		case <-t.C:
			err := b.checkStore(dir)
			if err == nil {
				continue
			}
			// Close stops the server too, and says so before it does.
			if !b.closing.Load() && onClosed != nil {
				onClosed(err)
			}
			return
		}
	}
}

// checkStore returns why the process has to start again, if it has to: its server gave the
// store up, or started when there was no room - JetStream sets its limit then, by the space
// it finds, and keeps to it - and now the disk takes writes. While the disk does not, a new
// start would change nothing, and would take away the API, which serves the graph all the
// same.
func (b *Broker) checkStore(dir string) error {
	why := ""
	for _, e := range b.ns.Healthz(&server.HealthzOptions{Details: true}).Errors {
		if e.Type == server.HealthzErrorJetStream || strings.Contains(e.Error, "write error") {
			why = e.Error
			break
		}
	}
	if why == "" && !b.storeFull {
		return nil
	}
	if err := takesWrites(dir); err != nil {
		metrics.BrokerConnected.Set(0) // the connection is up, and carries nothing
		if !b.storeFull {
			b.sayFull(dir, err)
		}
		return nil
	}
	if why == "" {
		why = "it started without room, and keeps to what it found"
	}
	return fmt.Errorf("nats: the disk of the event bus in %s refused writes and takes them again: the embedded server has to start anew (%s)", dir, why)
}

// sayFull says, once, that the store's disk takes no writes.
func (b *Broker) sayFull(dir string, err error) {
	b.storeFull = true
	slog.Error("event bus: the disk of its store is full or cannot be written: reports are refused until it can", "store", dir, "err", err)
}

// takesWrites tells whether a file of storeRoom can be written in dir.
func takesWrites(dir string) error {
	f := filepath.Join(dir, ".room")
	err := atomicfile.Write(f, make([]byte, storeRoom), 0o600)
	_ = os.Remove(f)
	return err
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
