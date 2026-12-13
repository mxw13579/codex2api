package wsrelay

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
)

func TestMultiProxyMonitorConnectionStates(t *testing.T) {
	m := &Manager{}
	const first, second = "http://one.invalid", "http://two.invalid"
	attach := func(id int64, addr string) *WsConnection {
		wc := NewWsConnection(nil, NewSession(id, m), "wss://example.invalid")
		wc.dialProxyURL = addr
		m.adoptConnectionCapacity(wc)
		return wc
	}
	attach(1, first).session.AddPendingRequest("busy")
	attach(1, first)
	attach(2, second)
	dialing := m.newCapacitySlotLocked(1)
	dialing.proxyURL, dialing.dialing = second, true
	exits := []auth.MultiProxyExitSnapshot{{RouteURL: first}, {RouteURL: second}}
	m.FillProxyConnections(1, exits)
	if exits[0].WSIdle != 1 || exits[0].WSBusy != 1 || exits[0].WSDialing != 0 ||
		exits[1].WSDialing != 1 || exits[1].WSBusy != 0 || exits[1].WSIdle != 0 {
		t.Fatal("incorrect per-account connection states")
	}

	attach(1, "")
	attach(1, second).SetState(StateDisconnected)
	aggregate := []auth.MultiProxyExitSnapshot{{Available: true}}
	m.FillProxyConnections(1, aggregate)
	if aggregate[0].WSBusy != 1 || aggregate[0].WSIdle != 2 || aggregate[0].WSDialing != 1 {
		t.Fatal("single exit must include all live routes and pending dials for this account")
	}
	for _, entries := range [][]auth.MultiProxyExitSnapshot{
		{{}},
		{{Available: true}, {RouteURL: second}},
	} {
		m.FillProxyConnections(1, entries)
		if entries[0].WSBusy != 0 || entries[0].WSIdle != 0 || entries[0].WSDialing != 0 {
			t.Fatal("unavailable or non-unique empty route collected connections")
		}
	}
}

func TestMultiProxyRetireWebsocketRoute(t *testing.T) {
	m := GetManager()
	const id int64 = 790109
	defer m.retireAccountConnections(id)
	healthy := drainTestConn(t, m, id, "healthy")
	healthy.dialProxyURL = "http://healthy.invalid"
	m.adoptConnectionCapacity(healthy)
	bindDownstream(m, "keep-response", healthy, make(chan struct{}))
	if urls := m.AccountEgressBindings(id); len(urls) != 1 || urls[0] != healthy.dialProxyURL {
		t.Fatal("drain check missed a live response binding")
	}
	removed := drainTestConn(t, m, id, "removed")
	removed.dialProxyURL = "http://removed.invalid"
	m.adoptConnectionCapacity(removed)
	m.retireAccountConnections(id, removed.dialProxyURL)
	bound, _ := m.lookupResponseConn("keep-response", id, "key-1")
	if removed.IsConnected() || !healthy.IsConnected() || bound != healthy {
		t.Fatal("retirement should keep healthy WebSocket routes and their response bindings")
	}
}

func TestRetireAccountConnectionsScopeAndRelease(t *testing.T) {
	m := GetManager()
	const id int64 = 790101
	idle := drainTestConn(t, m, id, "idle")
	m.adoptConnectionCapacity(idle)
	bindDownstream(m, "retire-idle", idle, make(chan struct{}))
	blankSession := NewSession(id, m)
	blankSession.SetConnected(true)
	blank := NewWsConnection(nil, blankSession, idle.URL)
	blank.PoolKey = m.poolKey(id, idle.URL, "blank", "http://127.0.0.1:1234")
	m.connections.Store(blank.PoolKey, blank)
	m.sessions.Store(blank.PoolKey, blankSession)
	m.adoptConnectionCapacity(blank)
	other := drainTestConn(t, m, id+1, "idle")
	m.adoptConnectionCapacity(other)
	defer m.DiscardConnection(other)
	bindDownstream(m, "retire-other", other, make(chan struct{}))
	busy := drainTestConn(t, m, id, "busy")
	m.adoptConnectionCapacity(busy)
	pending := busy.session.AddPendingRequest("busy")
	bindDownstream(m, "retire-busy", busy, make(chan struct{}))
	wake := m.accountWaitSignal(id)

	RetireAccountConnections(id)
	RetireAccountConnections(id)
	select {
	case <-wake:
	default:
		t.Fatal("retirement did not wake account waiters")
	}
	if idle.IsConnected() || idle.session.IsConnected() || blank.IsConnected() || !other.IsConnected() {
		t.Fatal("retirement must close only the target account's idle connections")
	}
	if bound, _ := m.lookupResponseConn("retire-other", id+1, "key-1"); bound != other {
		t.Fatal("other account lost its binding")
	}
	if !busy.IsConnected() || !busy.session.IsConnected() || pending.Ctx.Err() != nil {
		t.Fatal("retirement interrupted an active request")
	}
	m.BindResponseConn("retire-late", busy, "busy", id, "key-1")
	m.respConnMu.Lock()
	for _, key := range []string{"retire-idle", "retire-busy", "retire-late"} {
		if _, ok := m.respConnBindings[key]; ok {
			t.Errorf("retained binding %q", key)
		}
	}
	m.respConnMu.Unlock()
	response := &WsResponse{manager: m, conn: busy, pendingReq: pending, streamCompleted: true}
	if err := response.Close(); err != nil {
		t.Fatal(err)
	}
	if busy.IsConnected() || m.accountConnectionCount(id) != 0 {
		t.Fatal("completed retired connection still holds capacity")
	}
}

func TestRetireAccountConnectionsDuringDial(t *testing.T) {
	for _, phase := range []string{"dialing", "stored"} {
		t.Run(phase, func(t *testing.T) {
			url, handshakes := newCountingWSServer(t)
			m := NewManager()
			defer m.Stop()
			account := &auth.Account{DBID: 790102}
			ctx, cancel := context.WithTimeout(proxy.WithAccountBoundEgress(context.Background(), ""), 5*time.Second)
			defer cancel()
			started := make(chan struct{})
			resume := make(chan struct{})
			pause := sync.OnceFunc(func() {
				close(started)
				select {
				case <-resume:
				case <-ctx.Done():
				}
			})
			firstCtx := ctx
			if phase == "dialing" {
				dial := m.dialer.NetDialContext
				m.dialer.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					pause()
					return dial(ctx, network, addr)
				}
			} else {
				firstCtx = withConnectionCapacityKind(ctx, nil, []byte(`{"generate":false,"input":[]}`))
				m.afterConnectionStored = func(*WsConnection) { pause() }
			}
			type result struct {
				wc  *WsConnection
				pr  *PendingRequest
				err error
			}
			first := make(chan result, 1)
			go func() {
				wc, pr, err := m.AcquireConnection(firstCtx, account, url, "shared", nil, "")
				first <- result{wc, pr, err}
			}()
			select {
			case <-started:
			case <-ctx.Done():
				t.Fatal("acquire did not reach the dial barrier")
			}
			m.retireAccountConnections(account.ID())
			if phase == "stored" {
				// 清空空白保留池时，刚入池的退役拨号仍属于首个请求。
				lock, release := m.accountLock(account.ID())
				lock.Lock()
				m.reclaimConnectionCapacity(connectionCapacityRequest{accountID: account.ID(), kind: capacityBlank})
				lock.Unlock()
				release()
			}
			close(resume)
			old := <-first
			if old.err != nil || !old.wc.IsConnected() || old.pr.Ctx.Err() != nil || handshakes.Load() != 1 {
				t.Fatalf("original dial failed or retried: %v", old.err)
			}
			fresh, pending, err := m.AcquireConnection(ctx, account, url, "shared", nil, "")
			if err != nil || fresh == old.wc || handshakes.Load() != 2 {
				t.Fatalf("same-key replacement failed: %v", err)
			}
			m.BindResponseConn("shared-response", fresh, "shared", account.ID(), "key-1")
			finishStatelessRequest(t, m, old.wc, old.pr, "shared", "shared-response", "key-1")
			m.DiscardConnection(old.wc) // 模拟迟到的 reader 回调。
			if old.wc.IsConnected() || !fresh.IsConnected() || m.accountConnectionCount(account.ID()) != 1 {
				t.Fatal("late release closed the wrong connection")
			}
			if session, _ := m.sessions.Load(fresh.PoolKey); session != fresh.session {
				t.Fatal("late cleanup removed the replacement session")
			}
			if bound, _ := m.lookupResponseConn("shared-response", account.ID(), "key-1"); bound != fresh {
				t.Fatal("late completion displaced the replacement binding")
			}
			finishStatelessRequest(t, m, fresh, pending, "shared", "", "")
		})
	}
}

func TestRetireAccountConnectionsDuringPreferredProbe(t *testing.T) {
	m := NewManager()
	defer m.Stop()
	wc := drainTestConn(t, m, 790103, "probe")
	m.adoptConnectionCapacity(wc)
	m.BindResponseConn("probe", wc, "probe", wc.session.AccountID, "key-1")
	m.probeFunc = func(*WsConnection) bool {
		m.retireAccountConnections(wc.session.AccountID)
		return true
	}
	got, _, _ := m.AcquirePreferredConnection("probe", wc.session.AccountID, "key-1")
	if got != nil || wc.IsConnected() || responseBindingCount(m) != 0 {
		t.Fatal("successful probe handed out a retired connection")
	}
}

func TestRetireAccountConnectionsConcurrentRelease(t *testing.T) {
	m := NewManager()
	defer m.Stop()
	const id int64 = 790105
	for range 16 {
		wc := drainTestConn(t, m, id, "shared")
		m.adoptConnectionCapacity(wc)
		pr := wc.session.AddPendingRequest("shared")
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			m.retireAccountConnections(id)
		})
		wg.Go(func() {
			<-start
			m.BindResponseConn("completed", wc, "shared", id, "key-1")
			wc.session.RemovePendingRequest(pr.RequestID)
			m.ReleaseConnection(wc)
		})
		close(start)
		wg.Wait()
		if wc.IsConnected() || m.ConnectionCount() != 0 || m.SessionCount() != 0 || m.accountConnectionCount(id) != 0 || responseBindingCount(m) != 0 {
			t.Fatal("concurrent retirement and release left a connection, session, slot or binding")
		}
	}
}

func TestRetireAccountConnectionsUnusedLease(t *testing.T) {
	m := NewManager()
	defer m.Stop()
	wc := drainTestConn(t, m, 790104, "unused")
	m.adoptConnectionCapacity(wc)
	pr := wc.session.AddPendingRequest("unused")
	m.retireAccountConnections(wc.session.AccountID)
	wc.session.RemovePendingRequest(pr.RequestID)
	m.releaseUnusedChatCapacity(wc)
	if wc.IsConnected() || m.accountConnectionCount(wc.session.AccountID) != 0 {
		t.Fatal("retired connection survived an unsent request")
	}
}
