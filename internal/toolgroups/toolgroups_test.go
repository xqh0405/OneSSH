package toolgroups

import (
	"strings"
	"testing"
)

func TestParseAcceptsTrimmedListAndRejectsUnknownGroup(t *testing.T) {
	disabled, err := Parse(" Scripts , search ,")
	if err != nil {
		t.Fatal(err)
	}
	if !disabled[Scripts] || !disabled[Search] {
		t.Fatalf("解析结果 = %#v", disabled)
	}
	if disabled.Enabled(Scripts) || !disabled.Enabled(Exec) {
		t.Fatalf("启用判定错误: %#v", disabled)
	}
	if names := disabled.Names(); strings.Join(names, ",") != "search,scripts" {
		t.Fatalf("禁用分组名 = %v", names)
	}

	// 拼错分组名必须在启动时报错：静默忽略等于运维以为关掉的工具其实还暴露着。
	if _, err := Parse("scripts_recall"); err == nil || !strings.Contains(err.Error(), "未知工具组") {
		t.Fatalf("未知分组错误 = %v", err)
	}
}

func TestParseEmptySpecDisablesNothing(t *testing.T) {
	disabled, err := Parse("")
	if err != nil {
		t.Fatal(err)
	}
	if len(disabled) != 0 {
		t.Fatalf("空配置禁用了分组: %#v", disabled)
	}
	for _, def := range All {
		if !disabled.Enabled(def.Group) {
			t.Fatalf("分组 %s 默认未启用", def.Group)
		}
	}
}

func TestParseListAndUnion(t *testing.T) {
	disabled, err := ParseList([]string{" Scripts ", "files", ""})
	if err != nil {
		t.Fatal(err)
	}
	if !disabled[Scripts] || !disabled[Files] {
		t.Fatalf("ParseList = %#v", disabled)
	}
	if _, err := ParseList([]string{"nope"}); err == nil {
		t.Fatal("未知分组应报错")
	}
	merged := Union(Disabled{Exec: true}, disabled)
	if !merged[Exec] || !merged[Scripts] || !merged[Files] {
		t.Fatalf("Union = %#v", merged)
	}
	names, err := NormalizeList([]string{"files", "scripts", "files"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "files,scripts" {
		t.Fatalf("NormalizeList = %v", names)
	}
}

func TestAllDisabled(t *testing.T) {
	disabled := AllDisabled()
	if len(disabled) != len(All) {
		t.Fatalf("AllDisabled size = %d, want %d", len(disabled), len(All))
	}
	for _, def := range All {
		if disabled.Enabled(def.Group) {
			t.Fatalf("分组 %s 未被禁用", def.Group)
		}
	}
}

// 已下线的分组名要从旧配置里安静消失，而不是让升级后的实例启动失败：
// ONESSH_DISABLED_TOOLS 与既有令牌的 disabled_tools 里都可能还留着 "memory"。
func TestParseIgnoresRemovedGroupNames(t *testing.T) {
	disabled, err := Parse("memory, scripts")
	if err != nil {
		t.Fatalf("已下线分组名不该报错: %v", err)
	}
	if !disabled[Scripts] || len(disabled) != 1 {
		t.Fatalf("解析结果 = %#v", disabled)
	}
	names, err := NormalizeList([]string{"memory", "files"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "files" {
		t.Fatalf("NormalizeList = %v，已下线分组名应被丢弃", names)
	}
	// 只有精确的下线分组名被忽略，带后缀的名字仍然算拼写错误。
	if _, err := Parse("memory_recall"); err == nil || !strings.Contains(err.Error(), "未知工具组") {
		t.Fatalf("未知分组错误 = %v", err)
	}
}
