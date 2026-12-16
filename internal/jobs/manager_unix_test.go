//go:build unix

package jobs

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"onessh/internal/execx"
)

// trackedJobCommand 的外层脚本依赖 POSIX shell，Windows 原生环境没有 sh，只在 unix 上验证。
func TestTrackedJobCommandRecordsExplicitExit(t *testing.T) {
	dir := t.TempDir()
	script := `d=` + execx.SHQ(dir) + `; export d; ` + trackedJobCommand("exit 7")
	result := exec.Command("sh", "-c", script)
	if output, err := result.CombinedOutput(); err != nil {
		t.Fatalf("外层 shell 不应随用户 exit 退出: %v output=%s", err, output)
	}
	code, err := os.ReadFile(filepath.Join(dir, "exit"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(code)) != "7" {
		t.Fatalf("记录的退出码=%q，期望 7", code)
	}
}
