package wsrelay

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/codex2api/auth"
	"github.com/codex2api/proxy"
	"github.com/gorilla/websocket"
)

type connectionDialRequest struct {
	account       *auth.Account
	url           string
	poolKey       string
	sessionKey    string
	headers       http.Header
	proxyOverride string
	capacity      *connectionCapacitySlot
	// dialKind 标记发起握手的取连路径，仅供 [WS-Stats] 统计。
	dialKind connectionDialKind
}

func (m *Manager) createConnection(ctx context.Context, input connectionDialRequest) (wc *WsConnection, err error) {
	defer func() {
		if err != nil {
			input.capacity.release()
		}
	}()
	dialer, dialProxy, err := m.connectionDialer(ctx, input)
	if err != nil {
		return nil, err
	}
	session := m.newDialSession(input)
	observer := proxy.ProxyObservationLease(ctx).WSObserver()
	dialStarted := time.Now()
	conn, resp, err := dialer.DialContext(ctx, input.url, input.headers)
	m.connStats.recordHandshake(ctx, input.account.ID(), input.dialKind, time.Since(dialStarted), resp, err)
	if observer != nil && classifyHandshake(ctx, resp, err) != "canceled" {
		observer.RecordHandshake(err == nil)
	}
	cookieTrace := proxy.NewUpstreamCookieTrace(ctx, input.account, "websocket", "", input.headers, resp)
	if err != nil {
		m.sessions.CompareAndDelete(input.poolKey, session)
		session.Close()
		return nil, formatDialHandshakeError(err, resp)
	}
	logCompressionNegotiation(resp, input.account.ID())
	// gorilla 把拨号用的 ctx 挂在握手响应的 Request 上，连接在池里多久就留着这个响应
	// 多久。拨号已经结束，换成不带值的 ctx，池化连接就不再留住发起拨号那个请求的整条
	// ctx 和挂在上面的请求级状态；握手状态码和响应头不变，也没有地方再读这个 ctx。
	if resp != nil && resp.Request != nil {
		resp.Request = resp.Request.WithContext(context.Background())
	}
	wc = m.wrapDialedConnection(dialedConnection{conn: conn, response: resp, session: session, request: input})
	wc.dialProxyURL = dialProxy
	wc.wsObserver = observer
	wc.cookieTrace = cookieTrace
	input.capacity.attach(wc)
	select {
	case <-m.stopCleanup:
		m.DiscardConnection(wc)
		return nil, context.Canceled
	default:
		wc.installControlHandlers()
		wc.StartReadPump()
		return wc, nil
	}
}

func (m *Manager) connectionDialer(ctx context.Context, input connectionDialRequest) (*websocket.Dialer, string, error) {
	dialer := *m.dialer
	proxyURL := effectiveProxyURL(input.account, input.proxyOverride)
	dialProxy := proxy.CodexDialProxyURL(input.account, proxyURL)
	if boundProxy, ok := proxy.AccountBoundEgress(ctx); ok {
		dialProxy = strings.TrimSpace(boundProxy)
		dialer.Proxy = nil
	}
	if dialProxy != "" {
		if err := configureWebsocketDialerProxy(&dialer, dialProxy); err != nil {
			return nil, "", err
		}
	}
	return &dialer, dialProxy, nil
}

// 使用取连时已经加锁的键，避免换代理期间重新计算出另一个会话键。
func (m *Manager) newDialSession(input connectionDialRequest) *Session {
	if value, ok := m.sessions.Load(input.poolKey); ok {
		value.(*Session).Close()
	}
	session := NewSession(input.account.ID(), m)
	if key := strings.TrimSpace(input.sessionKey); key != "" {
		session.ID = key
	}
	m.sessions.Store(input.poolKey, session)
	return session
}

type dialedConnection struct {
	conn     *websocket.Conn
	response *http.Response
	session  *Session
	request  connectionDialRequest
}

func (m *Manager) wrapDialedConnection(input dialedConnection) *WsConnection {
	wc := NewWsConnection(input.conn, input.session, input.request.url)
	wc.account = input.request.account
	wc.PoolKey = input.request.poolKey
	wc.upstreamUserAgent = strings.TrimSpace(input.request.headers.Get("User-Agent"))
	wc.upstreamUserAgentKnown = true
	wc.upstreamClientIdentity = websocketClientIdentity(input.request.headers)
	wc.upstreamVersion = strings.TrimSpace(input.request.headers.Get("Version"))
	wc.httpResp = input.response
	wc.onDisconnected = m.getOnDisconnected()
	wc.onReadFailure = m.DiscardConnection
	input.session.SetConnected(true)
	return wc
}
