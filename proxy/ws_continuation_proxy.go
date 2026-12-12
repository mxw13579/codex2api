package proxy

// WebsocketContinuationProxy 供多代理选路查询原 WS 连接的代理 URL。
// 未注册时为 nil，未命中或未使用普通代理时返回空串。返回值可能含凭据，禁止记录。
var WebsocketContinuationProxy func(responseID string, accountID int64, apiKey string) string
