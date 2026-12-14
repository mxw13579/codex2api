# Codex Persistent 协议兼容

官方依据：[Codex 0.177.4 模型清单](https://github.com/openai/codex/blob/rust-v0.177.4/codex-rs/models-manager/models.json)、[强度转换](https://github.com/openai/codex/blob/rust-v0.177.4/codex-rs/protocol/src/openai_models/reasoning_effort.rs#L36-L37)。Persistent 是长任务模式，客户端显示 `persistent`，普通 Responses 请求发送 `reasoning.effort: "disabled"`；不是 `none`。网关不模拟客户端的任务循环、预算续期或专用指令。

- 首版仅对官方清单明确支持的 `gpt-6.3-astra` 启用。模型能力清单仍采用已有上游数据，不捏造其他账号、模型或中转的能力。未支持模型保留原处理，其他强度包括 Ultra、Max 不改。
- 原生 Codex 支持官方 `disabled` 和用户可读别名 `persistent`，两者线上协议值均为 `disabled`。覆盖 Responses HTTP/WS、Compact、Chat `reasoning_effort`、Messages `output_config.effort`。严格兼容检查认可这两个等价值，不豁免其他有损转换。保留 `reasoning` 其他字段、客户端指令和 `configuration_update` 历史。
- 后台模型别名用 `gpt-6.3-astra(persistent)`，执行 Payload 规则时以转换后的 `disabled` 匹配，专用 Compact 上游不执行规则。原生 Codex 用量强度标注请求档位 `persistent`，不反映后续规则覆写；出站诊断记录真实值（未覆写时为 `disabled`）；不把第三方中转的同名字段标成 Persistent。原生 OpenAI Responses 中转的嵌套字段保持原样。
- 只用本地合成请求测试。不更改线上设置、其他供应商策略、调度或计费。网关转发不代表具体上游套餐已开放该模式。
