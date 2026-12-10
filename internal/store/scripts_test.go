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

	first, created, err := st.SaveScript(ctx, ScriptSave{Name: "disk-usage", Description: "检查挂载点", Content: "#!/bin/bash\ndf -h\n", Now: 100})
	if err != nil {
		t.Fatal(err)
	}
	if !created {
		t.Fatal("首次保存应标记为新建")
	}
	if first.Name != "disk-usage" || first.Content == "" {
		t.Fatalf("保存结果异常: %+v", first)
	}

	second, created, err := st.SaveScript(ctx, ScriptSave{Name: "disk-usage", Description: "更新后的说明", Content: "df -h\n", Now: 200})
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
	if _, _, err = st.SaveScript(ctx, ScriptSave{Name: "hello", Content: body, Now: 10}); err != nil {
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
	script, _, err := st.SaveScript(ctx, ScriptSave{Name: "cleanup", Content: "rm -f /tmp/x\n", Now: 10})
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

func TestScriptOwnerSurvivesOverwrite(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	created, _, err := st.SaveScript(ctx, ScriptSave{Name: "restart-nginx", Content: "systemctl restart nginx\n", OwnerTokenID: 7, Now: 10})
	if err != nil {
		t.Fatal(err)
	}
	if !created.OwnerTokenID.Valid || created.OwnerTokenID.Int64 != 7 {
		t.Fatalf("新建脚本应记录归属令牌: %+v", created.OwnerTokenID)
	}

	// 管理员（OwnerTokenID=0）覆盖正文时归属必须保持不变：否则一次管理端编辑
	// 就会把令牌创建的脚本变成人人可改，等于绕过归属检查。
	updated, again, err := st.SaveScript(ctx, ScriptSave{Name: "restart-nginx", Content: "systemctl reload nginx\n", Now: 20})
	if err != nil {
		t.Fatal(err)
	}
	if again {
		t.Fatal("同名覆盖不应标记为新建")
	}
	if !updated.OwnerTokenID.Valid || updated.OwnerTokenID.Int64 != 7 {
		t.Fatalf("覆盖后归属被改写: %+v", updated.OwnerTokenID)
	}

	list, err := st.ListScripts(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || !list[0].OwnerTokenID.Valid || list[0].OwnerTokenID.Int64 != 7 {
		t.Fatalf("列表未带出归属: %+v", list)
	}

	// 别的令牌写同名脚本必须被存储层挡住（MCP 侧的预检查只是先给个好懂的理由，
	// 真正防并发覆盖的是 upsert 的 WHERE）
	if _, _, err = st.SaveScript(ctx, ScriptSave{Name: "restart-nginx", Content: "echo pwned\n", OwnerTokenID: 8, Now: 30}); !errors.Is(err, ErrScriptNotOwned) {
		t.Fatalf("其它令牌覆盖应返回 ErrScriptNotOwned，得到 %v", err)
	}
	guarded, err := st.GetScriptByName(ctx, "restart-nginx")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(guarded.Content, "pwned") {
		t.Fatalf("正文被越权改写: %q", guarded.Content)
	}

	// 管理员（OwnerTokenID=0）照旧可以改，且不会改变归属
	if _, _, err = st.SaveScript(ctx, ScriptSave{Name: "restart-nginx", Content: "echo admin\n", Now: 40}); err != nil {
		t.Fatalf("管理员应能覆盖: %v", err)
	}
	adminEdit, err := st.GetScriptByName(ctx, "restart-nginx")
	if err != nil {
		t.Fatal(err)
	}
	if !adminEdit.OwnerTokenID.Valid || adminEdit.OwnerTokenID.Int64 != 7 {
		t.Fatalf("管理员覆盖后归属被改写: %+v", adminEdit.OwnerTokenID)
	}
}
