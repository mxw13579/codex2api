package promptfilter

import (
	"crypto/sha256"
	"reflect"
	"sync/atomic"
)

// preparedConfig 是配置快照发布时一次性预计算的运行期产物。快照发布方
// （auth.Store）调用 PrepareConfig 后，热路径通过 Config 里的不导出指针找到它，
// 不再每请求反复执行 NormalizeConfig、json.Marshal 引擎键和 SHA-256 摘要。
//
// 复用前必须确认请求配置仍是这份快照的未修改副本：逐字段做浅比较（字符串比较
// 内容，切片/映射/指针比较身份），只放过 promptRequestSecurityState 按请求覆写的
// 三个布尔开关。任何其他字段被改过、或切片被替换，都会退回原有的逐请求规范化
// 路径，结果与改前一致。
type preparedConfig struct {
	// source 是 PrepareConfig 返回并由快照发布方持有的配置值（已规范化）。
	source Config

	detectionConfig Config
	detectionKey    string
	detectionDigest [sha256.Size]byte
	// 引擎只在编译成功后缓存；失败时与改前一样每次请求重试。并发首编译由
	// engineCache 的同键合并去重。
	detectionEngine  atomic.Pointer[Engine]
	configuredEngine atomic.Pointer[Engine]
}

// guardDetectionArtifacts 是一次请求解析出的检测引擎与其配置摘要，随
// DetectionContext 传给预检、检测器和延后审计，避免同一请求重复解析。
type guardDetectionArtifacts struct {
	engine *Engine
	err    error
	digest [sha256.Size]byte
}

// PrepareConfig 为已规范化的配置快照附加预计算产物，供快照发布方调用。返回值的
// 所有导出字段与输入完全相同。输入不是 NormalizeConfig 的不动点时原样返回、不附加
// 预计算，热路径照旧逐请求规范化，行为与改前一致。
// 主开关打开时立即编译检测引擎，避免把编译成本留给发布后的第一个请求。
func PrepareConfig(cfg Config) Config {
	cfg.prepared = nil
	if !reflect.DeepEqual(NormalizeConfig(cfg), cfg) {
		return cfg
	}
	prepared := &preparedConfig{}
	prepared.detectionConfig = legacyRegexDetectionConfig(cfg)
	prepared.detectionKey = engineCacheKey(prepared.detectionConfig)
	prepared.detectionDigest = sha256.Sum256([]byte(prepared.detectionKey))
	cfg.prepared = prepared
	prepared.source = cfg
	if cfg.Enabled {
		_, _ = prepared.detection()
	}
	return cfg
}

func (p *preparedConfig) detection() (*Engine, error) {
	if engine := p.detectionEngine.Load(); engine != nil {
		return engine, nil
	}
	engine, err := engineForKey(p.detectionConfig, p.detectionKey)
	if err != nil {
		return nil, err
	}
	p.detectionEngine.CompareAndSwap(nil, engine)
	return p.detectionEngine.Load(), nil
}

func (p *preparedConfig) configured() (*Engine, error) {
	if engine := p.configuredEngine.Load(); engine != nil {
		return engine, nil
	}
	cfg := p.source
	cfg.prepared = nil
	engine, err := engineForKey(cfg, engineCacheKey(cfg))
	if err != nil {
		return nil, err
	}
	p.configuredEngine.CompareAndSwap(nil, engine)
	return p.configuredEngine.Load(), nil
}

// preparedFor 返回仍然适用于 cfg 的预计算产物；cfg 不是快照的未修改副本时返回 nil。
func (cfg *Config) preparedFor() *preparedConfig {
	if cfg == nil || cfg.prepared == nil {
		return nil
	}
	prepared := cfg.prepared
	probe := *cfg
	// 这三个布尔开关由请求级安全状态按 API Key 绑定覆写；NormalizeConfig 对它们
	// 原样透传，也不依赖它们规范化其他字段（见 guard_prepared_config_test.go）。
	probe.Enabled = prepared.source.Enabled
	probe.Review.Enabled = prepared.source.Review.Enabled
	probe.Advanced.NewAPI.Enabled = prepared.source.Advanced.NewAPI.Enabled
	if !preparedShallowEqual(reflect.ValueOf(&probe).Elem(), reflect.ValueOf(&prepared.source).Elem()) {
		return nil
	}
	return prepared
}

// normalizeConfigForRequest 对快照的未修改副本直接复用（它已经是规范化不动点），
// 否则执行完整的 NormalizeConfig。
func normalizeConfigForRequest(cfg Config) Config {
	normalized, _ := normalizeConfigWithPrepared(cfg)
	return normalized
}

// normalizeConfigWithPrepared 同 normalizeConfigForRequest，并返回仍然有效的预计算
// 产物（无则为 nil），供同一阶段继续复用而不重复比较。
func normalizeConfigWithPrepared(cfg Config) (Config, *preparedConfig) {
	if prepared := cfg.preparedFor(); prepared != nil {
		return cfg, prepared
	}
	return NormalizeConfig(cfg), nil
}

// resolveGuardDetectionArtifacts 解析检测引擎（强制 Enabled/Mode=block 的规则视图）
// 与对应的配置摘要。预计算可用时零规范化、零序列化；否则与改前逐请求计算等价。
func resolveGuardDetectionArtifacts(cfg Config) *guardDetectionArtifacts {
	return resolveGuardDetectionArtifactsWith(cfg, cfg.preparedFor())
}

// resolveGuardDetectionArtifactsWith 使用调用方已确认适用于 cfg 的预计算产物
// （prepared 为 nil 时按 cfg 现算）。
func resolveGuardDetectionArtifactsWith(cfg Config, prepared *preparedConfig) *guardDetectionArtifacts {
	if prepared != nil {
		engine, err := prepared.detection()
		return &guardDetectionArtifacts{engine: engine, err: err, digest: prepared.detectionDigest}
	}
	detectionCfg := legacyRegexDetectionConfig(cfg)
	key := engineCacheKey(detectionCfg)
	engine, err := engineForKey(detectionCfg, key)
	return &guardDetectionArtifacts{engine: engine, err: err, digest: sha256.Sum256([]byte(key))}
}

func (a *guardDetectionArtifacts) engineOrError() (*Engine, error) {
	return a.engine, a.err
}

// detectionArtifacts 返回 Evaluate 已解析的产物；测试或外部直接构造的
// DetectionContext 没有预解析结果时按配置现算。
func (d DetectionContext) detectionArtifacts() *guardDetectionArtifacts {
	if d.detection != nil {
		return d.detection
	}
	return resolveGuardDetectionArtifacts(d.Config)
}

// resolveGuardGlobalModeNormalized 与 resolveGuardGlobalMode 等价，但要求 cfg 与
// guard 都已规范化，从而省去两次重复规范化。
func resolveGuardGlobalModeNormalized(cfg Config, guard GuardConfig) string {
	if !cfg.Enabled {
		return GuardModeOff
	}
	if guard.Mode != GuardModeInherit {
		return guard.Mode
	}
	switch cfg.Mode {
	case ModeBlock:
		return GuardModeEnforce
	case ModeWarn:
		return GuardModeWarn
	default:
		return GuardModeShadow
	}
}

// HasDeferredAudit 判断决策是否携带延后影子审计，不复制审计快照。
func (d Decision) HasDeferredAudit() bool {
	return d.deferredAudit != nil && len(d.deferredAudit.envelope.Segments) > 0
}

// preparedShallowEqual 逐字段比较两个值：标量与字符串比较内容，切片、映射、指针、
// 函数与通道比较身份（同一底层对象）。快照约定其内部切片/映射不可原地修改，因此
// 身份相同即内容相同；身份不同一律视为不同，退回慢路径，不会误用旧产物。
func preparedShallowEqual(a, b reflect.Value) bool {
	switch a.Kind() {
	case reflect.Struct:
		for index := 0; index < a.NumField(); index++ {
			if !preparedShallowEqual(a.Field(index), b.Field(index)) {
				return false
			}
		}
		return true
	case reflect.Slice:
		return a.Len() == b.Len() && a.Cap() == b.Cap() && a.Pointer() == b.Pointer()
	case reflect.Map, reflect.Pointer, reflect.UnsafePointer, reflect.Func, reflect.Chan:
		return a.Pointer() == b.Pointer()
	case reflect.String:
		return a.String() == b.String()
	case reflect.Bool:
		return a.Bool() == b.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return a.Int() == b.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return a.Uint() == b.Uint()
	case reflect.Float32, reflect.Float64:
		return a.Float() == b.Float()
	case reflect.Array:
		for index := 0; index < a.Len(); index++ {
			if !preparedShallowEqual(a.Index(index), b.Index(index)) {
				return false
			}
		}
		return true
	case reflect.Interface:
		if a.IsNil() || b.IsNil() {
			return a.IsNil() == b.IsNil()
		}
		return false
	default:
		return false
	}
}
