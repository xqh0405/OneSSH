package webapi

import (
	"context"
	"encoding/csv"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"onessh/internal/store"
)

func seedAudit(t *testing.T, st *store.Store, rows []store.Audit) {
	t.Helper()
	for _, row := range rows {
		if err := st.AddAudit(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuditExportCSV(t *testing.T) {
	st := newTestStore(t)
	seedAudit(t, st, []store.Audit{
		{Ts: 1000, Source: store.AuditSourceAdmin, Tool: "POST /login", OK: true, ParamsJSON: `{"ip":"1.2.3.4"}`},
		{Ts: 2000, Source: store.AuditSourceMCP, Tool: "exec", ParamsJSON: `{"command":"ls -la"}`, OK: false},
	})

	api := &API{Store: st}
	recorder := httptest.NewRecorder()
	api.auditExport(recorder, httptest.NewRequest(http.MethodGet, "/audit/export?format=csv", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("状态码 %d", recorder.Code)
	}
	if ct := recorder.Header().Get("Content-Type"); !strings.Contains(ct, "text/csv") {
		t.Fatalf("Content-Type = %q", ct)
	}
	if disposition := recorder.Header().Get("Content-Disposition"); !strings.Contains(disposition, "onessh-audit-") {
		t.Fatalf("缺少下载文件名: %q", disposition)
	}
	records, err := csv.NewReader(strings.NewReader(recorder.Body.String())).ReadAll()
	if err != nil {
		t.Fatalf("CSV 解析失败: %v", err)
	}
	// 表头 + 两行数据
	if len(records) != 3 {
		t.Fatalf("CSV 行数 = %d，期望 3: %q", len(records), recorder.Body.String())
	}
	if records[0][0] != "id" || records[0][2] != "source" {
		t.Fatalf("表头异常: %v", records[0])
	}
	// 默认按 id 倒序：最新的 exec 在前
	if records[1][3] != "exec" || records[2][3] != "POST /login" {
		t.Fatalf("导出行序异常: %v", records[1:])
	}
}

// 审计里的命令与参数是外部可控的；导出成 CSV 后被表格软件打开时，
// =/+/-/@ 开头的单元格会被当公式执行。
func TestAuditExportCSVEscapesFormulaCells(t *testing.T) {
	st := newTestStore(t)
	seedAudit(t, st, []store.Audit{
		{Ts: 1000, Source: store.AuditSourceMCP, Tool: "exec", OK: true, ParamsJSON: `=HYPERLINK("http://evil","x")`},
	})
	api := &API{Store: st}
	recorder := httptest.NewRecorder()
	api.auditExport(recorder, httptest.NewRequest(http.MethodGet, "/audit/export", nil))
	records, err := csv.NewReader(strings.NewReader(recorder.Body.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	params := records[1][len(records[1])-1]
	if !strings.HasPrefix(params, "'=") {
		t.Fatalf("公式开头未加前导单引号: %q", params)
	}
}

func TestAuditExportJSONAndFilters(t *testing.T) {
	st := newTestStore(t)
	seedAudit(t, st, []store.Audit{
		{Ts: 1000, Source: store.AuditSourceAdmin, Tool: "POST /login", OK: true},
		{Ts: 2000, Source: store.AuditSourceMCP, Tool: "exec", OK: false},
	})
	api := &API{Store: st}

	recorder := httptest.NewRecorder()
	api.auditExport(recorder, httptest.NewRequest(http.MethodGet, "/audit/export?format=json&tool=exec", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("状态码 %d", recorder.Code)
	}
	body := strings.TrimSpace(recorder.Body.String())
	if !strings.HasPrefix(body, "[") || !strings.HasSuffix(body, "]") {
		t.Fatalf("JSON 导出格式异常: %s", body)
	}
	if strings.Contains(body, "POST /login") {
		t.Fatalf("筛选条件未生效: %s", body)
	}
	if !strings.Contains(body, `"Tool":"exec"`) {
		t.Fatalf("缺少目标记录: %s", body)
	}

	// 非法格式与非法筛选都应当在写响应之前被拒
	bad := httptest.NewRecorder()
	api.auditExport(bad, httptest.NewRequest(http.MethodGet, "/audit/export?format=xml", nil))
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("非法 format 状态码 = %d", bad.Code)
	}
}

func TestDeleteAuditBefore(t *testing.T) {
	st := newTestStore(t)
	seedAudit(t, st, []store.Audit{
		{Ts: 1000, Tool: "old", OK: true},
		{Ts: 5000, Tool: "fresh", OK: true},
	})
	removed, err := st.DeleteAuditBefore(context.Background(), 3000)
	if err != nil {
		t.Fatal(err)
	}
	if removed != 1 {
		t.Fatalf("清理条数 = %d，期望 1", removed)
	}
	list, err := st.ListAudit(context.Background(), nil, nil, nil, nil, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Tool != "fresh" {
		t.Fatalf("保留策略异常: %+v", list)
	}
}
