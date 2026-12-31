package proxy

import (
	"log"
	"os"
	"testing"

	"github.com/codex2api/database"
)

// TestMain 只初始化一次 SQLite schema 模板：之后每个测试建库直接复制模板、跳过迁移，
// 把 -race 下每个测试 ~1.2s 的建库开销压到毫秒级。
func TestMain(m *testing.M) {
	// 全局遥测管理器一旦启动就停不下来：队列和每分钟的指标上报会在后面的测试里继续发送，
	// 打到当时全局 Resin 指向的假上游，没有 Resin 时还会真的访问公网。测试进程里不启动它。
	codexTelemetryGlobal.once.Do(func() {})
	cleanup, err := database.PrepareSQLiteSchemaTemplate()
	if err != nil {
		log.Printf("SQLite schema template unavailable, tests fall back to full migrations: %v", err)
		os.Exit(m.Run())
	}
	code := m.Run()
	cleanup()
	os.Exit(code)
}
