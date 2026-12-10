package webapi

import (
	"errors"
	"net/http"
	"net/url"
)

var errBadClientID = errors.New("客户端标识无效")

// oauthClients 列出动态注册的客户端。动态注册是匿名开放的，管理员需要一个地方
// 看清有哪些客户端、什么时候来的、是否还在换令牌，才能动手清理。
func (a *API) oauthClients(w http.ResponseWriter, r *http.Request) {
	list, err := a.Store.ListOAuthClients(r.Context())
	if err != nil {
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	jsonOut(w, http.StatusOK, map[string]any{"clients": list, "total": len(list)})
}

// oauthClient 撤销一个客户端：删掉它的访问令牌、授权码与刷新令牌，最后删客户端。
func (a *API) oauthClient(w http.ResponseWriter, r *http.Request) {
	clientID, err := url.PathUnescape(r.PathValue("clientID"))
	if err != nil || clientID == "" {
		apiError(w, http.StatusBadRequest, errBadClientID)
		return
	}
	revoked, err := a.Store.RevokeOAuthClient(r.Context(), clientID)
	if err != nil {
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	// 401/404 都不合适：客户端可能已经被清理过，撤销本身是幂等的。
	jsonOut(w, http.StatusOK, map[string]any{"client_id": clientID, "revoked_tokens": revoked})
}
