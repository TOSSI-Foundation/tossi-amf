// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
//
// SPDX-License-Identifier: Apache-2.0
//

package service

import (
	"encoding/hex"
	"fmt"
	tossilog "github.com/TOSSI-Foundation/Tossi-libs/util/logger"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/TOSSI-Foundation/Tossi-libs/ngap"
	"github.com/ishidawataru/sctp"
	"github.com/TOSSI-Foundation/tossi-amf/context"
	"github.com/TOSSI-Foundation/tossi-amf/logger"
	"github.com/TOSSI-Foundation/tossi-amf/metrics"
)

type NGAPHandler struct {
	HandleMessage      func(conn net.Conn, msg []byte)
	HandleNotification func(conn net.Conn, notificationData []byte)
}

const readBufSize uint32 = 131072

// set default read timeout to 2 seconds
var readTimeout syscall.Timeval = syscall.Timeval{Sec: 2, Usec: 0}

var (
	sctpListener *sctp.SCTPListener
	connections  sync.Map
	countMu      sync.Mutex

	// listenerMu guards sctpListener, which listenAndServe writes on the goroutine Run
	// starts and Stop reads on the goroutine that is terminating the AMF.
	listenerMu sync.RWMutex

	// served latches when this AMF first accepts an association. It is what makes
	// "holds none" a different state from "has never held one", and the reason a freshly
	// deployed AMF that no gNB has reached yet is not reported unhealthy.
	served atomic.Bool
	// shuttingDown records that Stop was called, so that an orderly termination closing
	// its associations does not read as the fault this detects.
	shuttingDown atomic.Bool
	// bindFailed records that the listener could not be created at all. Run starts exactly
	// one listenAndServe and nothing retries it, so the failure is terminal for this socket.
	// Whether it is terminal for the *AMF* depends on which path serves gNB traffic, which is
	// why Healthy consults directSctpServing rather than this flag alone.
	bindFailed atomic.Bool
	// directSctpServing records whether gNBs reach this AMF through the listener Run starts,
	// rather than through the SCTP load balancer. Captured once by Run instead of read at
	// check time: the server that answers the health endpoint is started before the
	// configuration is parsed into the AMF context (service/init.go starts it, then calls
	// InitAmfContext), so reading that field from a probe's goroutine races the startup
	// write. Run is called from the same goroutine as InitAmfContext and after it, so the
	// value it captures is settled.
	directSctpServing atomic.Bool
)

func setListener(listener *sctp.SCTPListener) {
	listenerMu.Lock()
	sctpListener = listener
	listenerMu.Unlock()
}

func currentListener() *sctp.SCTPListener {
	listenerMu.RLock()
	defer listenerMu.RUnlock()

	return sctpListener
}

// takeListener returns the listener and clears it in the same acquisition, so a second Stop
// has nothing left to close. sctp.SCTPListener.Close is a bare syscall.Close on a descriptor
// it does not invalidate, unlike a net.Listener, so closing the same one twice would close
// whatever descriptor number the kernel had handed out in between.
func takeListener() *sctp.SCTPListener {
	listenerMu.Lock()
	defer listenerMu.Unlock()

	listener := sctpListener
	sctpListener = nil

	return listener
}

var handler NGAPHandler

var sctpConfig sctp.SocketConfig = sctp.SocketConfig{
	InitMsg: sctp.InitMsg{
		NumOstreams:    3,
		MaxInstreams:   5,
		MaxAttempts:    2,
		MaxInitTimeout: 2,
	},
	NotificationHandler: func(notificationData []byte) error {
		logger.NgapLog.Debugw("Received SCTP notification of size bytes", "notification_data_count", len(notificationData))

		if handler.HandleNotification != nil {
			handler.HandleNotification(nil, notificationData)
		}
		return nil
	},
}

// captureServingPath records whether this AMF's own listener is what gNBs reach. Run calls it
// on the goroutine that has already parsed the configuration, which is what makes the read
// safe; Healthy then consults the result rather than the context.
func captureServingPath() {
	directSctpServing.Store(!context.AMF_Self().EnableSctpLb)
}

func Run(addresses []string, port int, h NGAPHandler) {
	handler = h

	captureServingPath()

	ips := []net.IPAddr{}

	for _, addr := range addresses {
		if netAddr, err := net.ResolveIPAddr("ip", addr); err != nil {
			logger.NgapLog.Errorw("Error resolving address ''", "addr", addr, "error", err)
		} else {
			logger.NgapLog.Debugw("Resolved address '' to", "addr", addr, "net_addr", netAddr)
			ips = append(ips, *netAddr)
		}
	}

	addr := &sctp.SCTPAddr{
		IPAddrs: ips,
		Port:    port,
	}

	go listenAndServe(addr, h)
}

func listenAndServe(addr *sctp.SCTPAddr, handler NGAPHandler) {
	listener, err := sctpConfig.Listen("sctp", addr)
	if err != nil {
		logger.NgapLog.Errorw("Failed to listen", "error", err)
		bindFailed.Store(true)

		return
	}

	setListener(listener)

	logger.NgapLog.Infow("Listen", "listener", listener.Addr())

	for {
		newConn, err := listener.AcceptSCTP()
		if err != nil {
			switch err {
			case syscall.EINTR, syscall.EAGAIN:
				logger.NgapLog.Debugw("AcceptSCTP", "accept_sctp", err)
			default:
				logger.NgapLog.Errorw("Failed to accept", "error", err)
			}
			continue
		}

		var info *sctp.SndRcvInfo
		if infoTmp, errGet := newConn.GetDefaultSentParam(); errGet != nil {
			logger.NgapLog.Errorw("Get default sent param failed, accept failed", "error", errGet)
			if err = newConn.Close(); err != nil {
				logger.NgapLog.Errorw("Close failed", "error", err)
			}
			continue
		} else {
			info = infoTmp
			logger.NgapLog.Debugw("Get default sent param[value]", "info", tossilog.Lazy(info))
		}

		info.PPID = ngap.PPID
		if errSet := newConn.SetDefaultSentParam(info); errSet != nil {
			logger.NgapLog.Errorw("Set default sent param failed, accept failed", "error", errSet)
			if err = newConn.Close(); err != nil {
				logger.NgapLog.Errorw("Close failed", "error", err)
			}
			continue
		} else {
			logger.NgapLog.Debugw("Set default sent param[value]", "info", tossilog.Lazy(info))
		}

		events := sctp.SCTP_EVENT_DATA_IO | sctp.SCTP_EVENT_SHUTDOWN | sctp.SCTP_EVENT_ASSOCIATION
		if errSubs := newConn.SubscribeEvents(events); errSubs != nil {
			logger.NgapLog.Errorw("Failed to accept", "error", errSubs)
			if err = newConn.Close(); err != nil {
				logger.NgapLog.Errorw("Close failed", "error", err)
			}
			continue
		} else {
			logger.NgapLog.Debugw("Subscribe SCTP event[DATA_IO, SHUTDOWN_EVENT, ASSOCIATION_CHANGE]")
		}

		if errSetR := newConn.SetReadBuffer(int(readBufSize)); errSetR != nil {
			logger.NgapLog.Errorw("Set read buffer failed, accept failed", "error", errSetR)
			if err = newConn.Close(); err != nil {
				logger.NgapLog.Errorw("Close failed", "error", err)
			}
			continue
		} else {
			logger.NgapLog.Debugw("Set read buffer to bytes", "read_buf_size", readBufSize)
		}

		// Set read timeout using SO_RCVTIMEO socket option
		// This is the proper way to set timeouts on SCTP sockets
		rawConn, err := newConn.SyscallConn()
		if err != nil {
			logger.NgapLog.Errorw("Get syscall conn failed, accept failed", "error", err)
			if err = newConn.Close(); err != nil {
				logger.NgapLog.Errorw("Close failed", "error", err)
			}
			continue
		}

		var setTimeoutErr error
		err = rawConn.Control(func(fd uintptr) {
			setTimeoutErr = syscall.SetsockoptTimeval(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &readTimeout)
		})
		if err != nil || setTimeoutErr != nil {
			logger.NgapLog.Errorw("Set read timeout error: control, setsockopt, accept failed", "error", err, "error_2", setTimeoutErr)
			if err = newConn.Close(); err != nil {
				logger.NgapLog.Errorw("Close failed", "error", err)
			}
			continue
		} else {
			logger.NgapLog.Debugw("Set read timeout", "read_timeout", tossilog.Lazy(readTimeout))
		}

		logger.NgapLog.Infow("SCTP association accepted", "ran_addr", fmt.Sprint(newConn.RemoteAddr()),
			"local_addr", localAddrText(newConn.LocalAddr()))
		connections.Store(newConn, true)
		served.Store(true)
		reportAssociationCount()

		go handleConnection(newConn, readBufSize, handler)
	}
}

// reportAssociationCount publishes how many associations the listener holds. The map is
// the authority for that number: AmfRanPool is keyed three ways — by connection, by remote
// address and by GnbId — so its length counts keys rather than associations.
//
// The count and the publish are taken under one lock so that two associations changing at
// once cannot leave the gauge holding the earlier of the two counts until the next event.
func reportAssociationCount() {
	countMu.Lock()
	defer countMu.Unlock()

	metrics.SetNgapAssociations(associationCount())
}

// associationCount reports how many SCTP associations this AMF currently terminates.
func associationCount() int {
	count := 0
	connections.Range(func(_, _ any) bool {
		count++
		return true
	})

	return count
}

// Healthy reports whether this AMF can serve a radio access network, and why not when it
// cannot.
//
// It is false in two cases, both of which a process-level check cannot see.
//
// The first is the one this exists for: the AMF has served at least one association and now
// holds none, with no shutdown requested. The AMF is up, its listener is bound, its SBI
// answers, and nobody is being served, which looks identical to an idle deployment.
//
// The second is the same fault reached from the other side: the listener never bound, so
// this AMF has served nobody and never will. That one is reported only where this listener
// is what gNBs reach, since an AMF fronted by the SCTP load balancer opens it and never
// uses it.
//
// A restart recovers the element. Whether it recovers service depends on the radio access
// network re-establishing its association, which not every implementation does, so the
// value claimed here is that the condition ends visibly rather than that traffic resumes.
//
// It also cannot loop: the latch lives in the process, so a restarted AMF has served
// nothing and reports healthy until a gNB attaches. A RAN that never comes back therefore
// costs exactly one restart, not a restart every failureThreshold.
//
// The two exclusions matter as much as the rule. An AMF that has never served is healthy,
// or a fresh deployment would restart in a loop before any gNB had the chance to connect,
// and no initial delay can cover a rig that sits deployed for hours first. An AMF that is
// terminating is healthy, because losing its associations is what it was asked to do.
//
// The latch also keeps this quiet where it does not apply: in a deployment whose gNBs
// connect to the SCTP load balancer, this AMF accepts no associations of its own, never
// latches, and so is never reported unhealthy by either case. What such a deployment's
// health does rest on, the gRPC server that sctplb connects to, is not represented here.
func Healthy() (bool, string) {
	switch {
	// First, and ahead of every fault below, because it is not a claim about whether this
	// AMF can serve: it says the question is no longer being asked. A pod that was told to
	// terminate is going away whatever the answer, so no fault of its own is worth
	// reporting - including one that will outlive it, like a listener that never bound.
	case shuttingDown.Load():
		return true, "shutting down"
	// An AMF that never bound has served nobody and never will, which is the same fault as
	// one that has stopped serving, reached from the other side. It goes above the
	// never-served case because that one is a phase and this one is terminal.
	//
	// Only where this socket is what gNBs reach, though. Run is called unconditionally, so
	// an AMF fronted by the SCTP load balancer also opens this listener and then never uses
	// it - associations are terminated by sctplb and reach this AMF over gRPC. Failing that
	// unused bind says nothing about whether such an AMF can serve, and restarting it for
	// that would be the false positive this signal exists to avoid.
	case bindFailed.Load() && directSctpServing.Load():
		return false, "the NGAP listener never bound"
	case !served.Load():
		return true, "no NGAP association has been served yet"
	case associationCount() == 0:
		return false, "every NGAP association has been lost"
	default:
		return true, "serving"
	}
}

func Stop() {
	logger.NgapLog.Infow("Close SCTP server")

	shuttingDown.Store(true)

	// The listener is nil if Listen failed, if termination beat the bind, or if Stop has
	// already run, and Stop runs before the AMF tells its peers it is unavailable, so it
	// must not end the process.
	if listener := takeListener(); listener != nil {
		if err := listener.Close(); err != nil {
			logger.NgapLog.Errorw("Stop failed", "error", err)
			logger.NgapLog.Infow("SCTP server may not close normally")
		}
	} else {
		logger.NgapLog.Infow("No SCTP listener to close")
	}

	// The association is the key of this map; its value is a bool.
	connections.Range(func(key, _ interface{}) bool {
		conn, ok := key.(net.Conn)
		if !ok {
			logger.NgapLog.Errorw("Connection map holds a key, cannot close it", "key", fmt.Sprintf("%T", key))
			return true
		}
		if err := conn.Close(); err != nil {
			logger.NgapLog.Errorw("Stop failed", "error", err)
		}
		return true
	})

	logger.NgapLog.Infow("SCTP server closed")
}

func handleConnection(conn *sctp.SCTPConn, bufsize uint32, handler NGAPHandler) {
	buf := make([]byte, bufsize)

	defer func() {
		connections.Delete(conn)
		reportAssociationCount()

		// Notify the NGAP dispatcher that this RAN connection has closed so that
		// its AmfRan entry is removed from AmfRanPool
		if handler.HandleMessage != nil {
			handler.HandleMessage(conn, nil)
		}

		// if AMF call Stop(), then conn.Close() will return EBADF because conn has been closed inside Stop()
		if err := conn.Close(); err != nil && err != syscall.EBADF {
			logger.NgapLog.Errorw("Close connection failed", "error", err)
		}
		logger.NgapLog.Infow("Connection[addr] closed", "conn", tossilog.Text(conn.RemoteAddr()))
	}()

	for {
		n, info, err := conn.SCTPRead(buf)
		if err != nil {
			switch err {
			case io.EOF, io.ErrUnexpectedEOF:
				logger.NgapLog.Debugw("Connection[addr] closed by peer (EOF)", "conn", tossilog.Lazy(conn.RemoteAddr()))
				return
			case syscall.EAGAIN:
				logger.NgapLog.Debugw("SCTP read timeout")
				// Timeout is set via SO_RCVTIMEO socket option, no need to reset
				continue
			case syscall.EINTR:
				logger.NgapLog.Debugw("SCTPRead interrupted", "error", err)
				continue
			case syscall.ECONNRESET:
				logger.NgapLog.Infow("Connection[addr] reset by peer", "conn", tossilog.Text(conn.RemoteAddr()))
				return
			case syscall.ENOTCONN:
				logger.NgapLog.Infow("Connection[addr] not connected", "conn", tossilog.Text(conn.RemoteAddr()))
				return
			default:
				logger.NgapLog.Errorw("Handle connection[addr] failed", "conn", tossilog.Text(conn.RemoteAddr()), "error", err)
				return
			}
		}

		// Check if this is a notification (MSG_NOTIFICATION flag)
		if info != nil && (info.Flags&sctp.MSG_NOTIFICATION) != 0 {
			logger.NgapLog.Debugw("Received connection-specific SCTP notification")
			if handler.HandleNotification != nil {
				handler.HandleNotification(conn, buf[:n])
			}
			continue
		}

		// Regular message handling
		if info == nil {
			logger.NgapLog.Warnw("Received SCTP message with nil SndRcvInfo, discarding packet")
			continue
		}

		if info.PPID != ngap.PPID {
			logger.NgapLog.Warnw("Received SCTP PPID ! (expected NGAP), discarding packet", "ppid", info.PPID, "ppid_2", ngap.PPID)
			continue
		}

		// Validate data length
		if n <= 0 {
			logger.NgapLog.Warnw("Received empty SCTP packet, discarding")
			continue
		}

		logger.NgapLog.Debugw("Read bytes", "n", n)
		logger.NgapLog.Debugw("Packet content", "hex", tossilog.Lazy(hex.Dump(buf[:n])))

		// TODO: concurrent on per-UE message
		handler.HandleMessage(conn, buf[:n])
	}
}

// localAddrText writes the address a gNB reached the AMF on, "10.42.166.186:38412": the SCTP endpoint lists every
// address it listens on, loopback and link-local ones too, which say nothing about the connection.
func localAddrText(a net.Addr) string {
	sa, ok := a.(*sctp.SCTPAddr)
	if !ok || sa == nil {
		return fmt.Sprint(a)
	}
	var ips []string
	for _, ip := range sa.IPAddrs {
		if !ip.IP.IsLoopback() && !ip.IP.IsLinkLocalUnicast() {
			ips = append(ips, ip.IP.String())
		}
	}
	if len(ips) == 0 {
		return fmt.Sprint(a)
	}
	return strings.Join(ips, ",") + ":" + strconv.Itoa(sa.Port)
}
