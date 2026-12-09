package webapi

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"onessh/internal/cryptox"
	"onessh/internal/hostmanager"
	"onessh/internal/memoryx"
	"onessh/internal/sshpool"
	"onessh/internal/store"
)

func TestScriptAdminCRUD(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, err := cryptox.New(bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	pool := sshpool.New(st, box)
	defer pool.Close()
	api := NewAPI(st, box, pool, hostmanager.New(st, box, pool), nil, nil, nil, nil, memoryx.New(st, memoryx.EmbeddingConfig{}), nil, nil).Handler()
	call := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		return w
	}
	decode := func(w *httptest.ResponseRecorder, v any) {
		t.Helper()
		if err := json.Unmarshal(w.Body.Bytes(), v); err != nil {
			t.Fatalf("解析响应失败: %v %s", err, w.Body.String())
		}
	}

	created := call(http.MethodPost, "/scripts", `{"name":"disk-usage","description":"检查挂载点","content":"#!/bin/bash\ndf -h\n"}`)
	if created.Code != http.StatusCreated {
		t.Fatalf("创建脚本 %d %s", created.Code, created.Body.String())
	}
	var script map[string]any
	decode(created, &script)
	id := int64(script["id"].(float64))

	// 列表只给概览：正文不下发，避免管理页把整个脚本库一次拉进浏览器
	list := call(http.MethodGet, "/scripts", "")
	if list.Code != http.StatusOK {
		t.Fatalf("列出脚本 %d %s", list.Code, list.Body.String())
	}
	if strings.Contains(list.Body.String(), "df -h") {
		t.Fatalf("列表泄漏了脚本正文: %s", list.Body.String())
	}
	var page struct {
		Scripts []map[string]any `json:"scripts"`
		Total   int64            `json:"total"`
	}
	decode(list, &page)
	if page.Total != 1 || len(page.Scripts) != 1 || page.Scripts[0]["bytes"].(float64) == 0 {
		t.Fatalf("列表内容异常: %s", list.Body.String())
	}

	detail := call(http.MethodGet, fmt.Sprintf("/scripts/%d", id), "")
	if detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "df -h") {
		t.Fatalf("读取详情 %d %s", detail.Code, detail.Body.String())
	}

	// 更新时名字不可改：请求里带别的 name 也应保留原名字
	updated := call(http.MethodPut, fmt.Sprintf("/scripts/%d", id), `{"name":"renamed","description":"新说明","content":"df -H\n"}`)
	if updated.Code != http.StatusOK {
		t.Fatalf("更新脚本 %d %s", updated.Code, updated.Body.String())
	}
	var updatedOut map[string]any
	decode(updated, &updatedOut)
	if updatedOut["name"] != "disk-usage" || !strings.Contains(updated.Body.String(), "df -H") {
		t.Fatalf("更新结果异常: %s", updated.Body.String())
	}

	// 非法脚本名与空正文必须在写库前挡住
	if bad := call(http.MethodPost, "/scripts", `{"name":"bad name","content":"echo"}`); bad.Code != http.StatusBadRequest {
		t.Fatalf("非法脚本名应 400，得到 %d", bad.Code)
	}
	if bad := call(http.MethodPost, "/scripts", `{"name":"empty","content":"   "}`); bad.Code != http.StatusBadRequest {
		t.Fatalf("空正文应 400，得到 %d", bad.Code)
	}

	if removed := call(http.MethodDelete, fmt.Sprintf("/scripts/%d", id), ""); removed.Code != http.StatusNoContent {
		t.Fatalf("删除脚本 %d %s", removed.Code, removed.Body.String())
	}
	if gone := call(http.MethodGet, fmt.Sprintf("/scripts/%d", id), ""); gone.Code != http.StatusNotFound {
		t.Fatalf("删除后应 404，得到 %d", gone.Code)
	}
	// 未注册的方法必须显式拒绝，而不是落到写逻辑里
	if bad := call(http.MethodPatch, fmt.Sprintf("/scripts/%d", id), `{}`); bad.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH 应 405，得到 %d", bad.Code)
	}
}
