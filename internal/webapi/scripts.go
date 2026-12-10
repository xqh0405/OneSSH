package webapi

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"onessh/internal/store"
)

type scriptInput struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Content     string `json:"content"`
}

// scripts 处理脚本库列表与新建。列表只带概览（不含正文），点开编辑时再按 id 取详情，
// 避免一屏几百个脚本把正文全量传给浏览器。
func (a *API) scripts(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			value, err := strconv.Atoi(raw)
			if err != nil || value < 1 {
				apiError(w, http.StatusBadRequest, errors.New("limit 必须是正整数"))
				return
			}
			limit = min(value, 200)
		}
		offset := 0
		if raw := r.URL.Query().Get("offset"); raw != "" {
			value, err := strconv.Atoi(raw)
			if err != nil || value < 0 {
				apiError(w, http.StatusBadRequest, errors.New("offset 必须是非负整数"))
				return
			}
			offset = value
		}
		list, err := a.Store.ListScripts(r.Context(), limit, offset)
		if err != nil {
			apiError(w, http.StatusInternalServerError, err)
			return
		}
		total, err := a.Store.CountScripts(r.Context())
		if err != nil {
			apiError(w, http.StatusInternalServerError, err)
			return
		}
		jsonOut(w, http.StatusOK, map[string]any{"scripts": list, "total": total})
		return
	}
	var in scriptInput
	// 256KiB 的限制在解码之后才检查，先给请求体封顶，避免超大 body 先把内存吃满。
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	name := strings.TrimSpace(in.Name)
	if err := store.ValidateScriptName(name); err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(in.Content) == "" {
		apiError(w, http.StatusBadRequest, errors.New("content 不能为空"))
		return
	}
	if len(in.Content) > store.MaxScriptBytes {
		apiError(w, http.StatusBadRequest, errors.New("脚本正文超过 256KiB 上限"))
		return
	}
	// 管理员新建的脚本 owner 为空：MCP 侧对这类脚本只读，只能从这里维护。
	script, created, err := a.Store.SaveScript(r.Context(), store.ScriptSave{
		Name:        name,
		Description: strings.TrimSpace(in.Description),
		Content:     in.Content,
		Now:         time.Now().Unix(),
	})
	if err != nil {
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	jsonOut(w, status, script)
}

// script 处理单个脚本的读取、更新与删除。更新时名字不可改：name 是唯一键与 MCP 的
// 调用凭据，改名等于删掉旧脚本再建新的，应该显式做两次操作。
func (a *API) script(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		script, err := a.Store.GetScript(r.Context(), id)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				apiError(w, http.StatusNotFound, err)
				return
			}
			apiError(w, http.StatusInternalServerError, err)
			return
		}
		jsonOut(w, http.StatusOK, script)
	case http.MethodDelete:
		if err = a.Store.DeleteScript(r.Context(), id); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				apiError(w, http.StatusNotFound, err)
				return
			}
			apiError(w, http.StatusInternalServerError, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPut:
		current, err := a.Store.GetScript(r.Context(), id)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				apiError(w, http.StatusNotFound, err)
				return
			}
			apiError(w, http.StatusInternalServerError, err)
			return
		}
		var in scriptInput
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err = json.NewDecoder(r.Body).Decode(&in); err != nil {
			apiError(w, http.StatusBadRequest, err)
			return
		}
		if strings.TrimSpace(in.Content) == "" {
			apiError(w, http.StatusBadRequest, errors.New("content 不能为空"))
			return
		}
		if len(in.Content) > store.MaxScriptBytes {
			apiError(w, http.StatusBadRequest, errors.New("脚本正文超过 256KiB 上限"))
			return
		}
		// 管理员不受归属限制（OwnerTokenID 留 0），而 upsert 只改正文与说明、
		// 不碰 owner_token_id，所以改一份令牌创建的脚本不会把它变成人人可改。
		updated, _, err := a.Store.SaveScript(r.Context(), store.ScriptSave{
			Name:        current.Name,
			Description: strings.TrimSpace(in.Description),
			Content:     in.Content,
			Now:         time.Now().Unix(),
		})
		if err != nil {
			apiError(w, http.StatusInternalServerError, err)
			return
		}
		jsonOut(w, http.StatusOK, updated)
	default:
		apiError(w, http.StatusMethodNotAllowed, errors.New("不支持的方法"))
	}
}
