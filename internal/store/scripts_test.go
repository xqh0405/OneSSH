package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

func TestScriptSaveAndUpdateKeepsID(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	first, created, err := st.SaveScript(ctx, "disk-usage", "检查挂载点", "#!/bin/bash\ndf -h\n", 100)
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("首次保存应标记为新建")
	}
	if first.Name != "disk-usage" || first.Content == "" {
		t.Fatalf("保存结果异常: %+v", first)
	}

	second, created, err := st.SaveScript(ctx, "disk-usage", "更新后的说明", "df -h\n", 200)
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("同名覆盖不应标记为新建")
	}
	if second.ID != first.ID {
		t.Fatalf("覆盖后 id 变了: %d → %d", first.ID, second.ID)
	}
	if second.Content != "df -h\n" || second.Description != "更新后的说明" || second.UpdatedAt != 200 {
		t.Fatalf("覆盖未生效: %+v", second)
	}
}

func TestScriptListReportsBytesWithoutContent(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	body := "#!/bin/bash\necho 你好\n"
	if _, _, err = st.SaveScript(ctx, "hello", "", body, 10); err != nil {
		t.Fatal(err)
	}
	list, err := st.ListScripts(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("期望 1 条，得到 %d", len(list))
	}
	// 中文字符按字节计：列表的 bytes 必须是字节数，前端展示才与正文实际大小一致
	if list[0].Bytes != int64(len(body)) {
		t.Fatalf("bytes = %d，期望 %d", list[0].Bytes, len(body))
	}
	total, err := st.CountScripts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if total != 1 {
		t.Fatalf("总数 = %d", total)
	}
}

func TestScriptDeleteAndMissingLookup(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	script, _, err := st.SaveScript(ctx, "cleanup", "", "rm -f /tmp/x\n", 10)
	if err != nil {
		t.Fatal(err)
	}
	if err = st.DeleteScript(ctx, script.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = st.GetScriptByName(ctx, "cleanup"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("删除后应查不到，得到 %v", err)
	}
	if err = st.DeleteScript(ctx, script.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("重复删除应返回 ErrNoRows，得到 %v", err)
	}
}

func TestValidateScriptName(t *testing.T) {
	valid := []string{"a", "disk-usage", "backup_2026", "check.disk", "A1"}
	for _, name := range valid {
		if err := ValidateScriptName(name); err != nil {
			t.Fatalf("%q 应合法: %v", name, err)
		}
	}
	invalid := []string{"", "-lead", ".hidden", "with space", "中文", "a/b", "x{y}", strings.Repeat("a", 65)}
	for _, name := range invalid {
		if err := ValidateScriptName(name); err == nil {
			t.Fatalf("%q 应被拒绝", name)
		}
	}
}
