# Smart：未确认客户端的默认提示词前置

## 规则

仅调整 Smart 下网关匹配到 Codex 默认模板的普通外部请求。身份取自协议转换前的 `AgentProfile` 快照；它用于兼容判断，不是认证、授权或内容安全审查。前置指令不保证模型忽略冲突指令。

- `consistent` 仍跳过 Codex 默认模板。`unknown`、`uncertain`、`conflicting` 自带非空 `instructions`、system 或 developer 文本时，不能因此豁免。普通用户文本、空白和工具定义本身不算系统指令。未带指令者维持原逻辑。
- 使用后台按模型和规则匹配的模板，`developer_prompt` 仍优先于 `default` / `default_raw`。若原指令在顶层 `instructions`，在同字段前加完整模板和空行，保留原字符串；若原指令在消息中，developer 模板放在前导 `additional_tools` 之后、原指令之前，default 模板仍放在顶层。保留原消息与工具顺序。显式管理规则仍按配置生效，不给没有匹配模板的模型硬编码提示词。
- 重试使用原始请求重建；只认首位完整匹配的当前模板，不能凭短前缀、UA 或元数据认定已经前置。保留 `previous_response_id` 的原生续链不重复插入历史 developer 消息；本轮显式重发的顶层指令按本轮处理。展开为完整上下文时按普通请求处理。
- 保留已有内部请求、探测、专用生图和非 Smart 路径边界，不更改 UA、版本、路由、账号或审查设置。

## 审计与验证

实际前置时 `agent_audit.prompt_action` 记录 `client_prefixed`，可与 `status`、`kind`、`declared`、`protocol` 及现有 `usage_logs.client_user_agent` 一起做受控聚合。兼容历史 `client_preserved`；不额外存储原始 UA、提示词、参数或会话，不自动信任 UA。采样范围受已有用量日志模式和保留期限限制。

以本地合成样本验证 Responses、Chat、Messages、HTTP 重试、WS 实际写出与审计、模板去重、模型分组及非 Smart 回归。无需数据库迁移或新统计页面。
