package wsrelay

import (
	"slices"
	"time"
)

const closeAccountRetired = "account_retired"

// RetireAccountConnections 在账号移除、禁用或换代理后退役该账号的现有连接。
// 已开始的拨号和在途请求可正常结束，之后新建的连接不受影响。
func RetireAccountConnections(accountID int64, removed ...string) {
	GetManager().retireAccountConnections(accountID, removed...)
}

func (m *Manager) retireAccountConnections(accountID int64, removed ...string) {
	// 复用的最终复验和新拨号占位都持有账号锁。这里不等 pool-key 锁，
	// 它可能正由网络拨号或探活持有。
	lock, release := m.accountLock(accountID)
	lock.Lock()
	var connections []*WsConnection
	m.capacityMu.Lock()
	for slot, wc := range m.connectionSlots[accountID] {
		if len(removed) > 0 && !slices.Contains(removed, slot.proxyURL) {
			continue
		}
		slot.retired.Store(true)
		// 拨号方建立首个 pending 后负责摘池，不能把入池与占位间的窗口当成空闲。
		if !slot.dialing {
			connections = append(connections, wc)
		}
	}
	m.capacityMu.Unlock()
	for _, wc := range connections {
		m.removeConnectionFromPool(wc)
	}
	lock.Unlock()
	release()

	m.notifyAccountWaiters(accountID)
	// 关闭可能阻塞或触发回调，移出账号锁后按旧指针收尾。
	for _, wc := range connections {
		m.releaseRetiredConnection(wc)
	}
}

// AccountEgressBindings reports live response continuations, including
// borrowed routes with no durable session affinity on this proxy.
func (m *Manager) AccountEgressBindings(accountID int64) []string {
	m.respConnMu.Lock()
	defer m.respConnMu.Unlock()
	now := time.Now()
	var urls []string
	for _, b := range m.respConnBindings {
		if b.accountID == accountID && b.expiresAt.After(now) && m.responseConnBindingLiveLocked(b.conn) && !b.conn.IsExpired() && !b.conn.IsOverAge() {
			urls = append(urls, b.conn.dialProxyURL)
		}
	}
	return urls
}

func (wc *WsConnection) retired() bool {
	slot := wc.capacitySlot.Load()
	return slot != nil && slot.retired.Load()
}

func (m *Manager) releaseRetiredConnection(wc *WsConnection) bool {
	if !wc.retired() {
		return false
	}
	if wc.session.PendingCount() == 0 {
		m.discardConnectionBounded(wc, closeAccountRetired, boundedCloseForceAfter)
	}
	return true
}
