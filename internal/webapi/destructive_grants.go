package webapi

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"onessh/internal/store"
)

type destructiveGrantInput struct {
	TokenID int64    `json:"token_id"`
	HostID  int64    `json:"host_id"`
	Verbs   []string `json:"verbs"`
	Reason  string   `json:"reason"`
}

// maxGrantReasonRunes 限制放行原因长度：它只用于审计与界面说明，不承载长文本。
const maxGrantReasonRunes = 200

func (a *API) destructiveGrants(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := a.Store.ListActiveDestructiveGrants(r.Context(), time.Now().Unix())
		if err != nil {
			apiError(w, http.StatusInternalServerError, err)
			return
		}
		jsonOut(w, http.StatusOK, list)
	case http.MethodPost:
		a.createDestructiveGrant(w, r)
	default:
		apiError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
	}
}

func (a *API) createDestructiveGrant(w http.ResponseWriter, r *http.Request) {
	var in destructiveGrantInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	if _, err := a.Store.GetToken(r.Context(), in.TokenID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			apiError(w, http.StatusBadRequest, errors.New("令牌不存在"))
			return
		}
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	h, err := a.Store.GetHost(r.Context(), in.HostID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			apiError(w, http.StatusBadRequest, errors.New("主机不存在"))
			return
		}
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	if h.ArchivedAt.Valid {
		apiError(w, http.StatusBadRequest, errors.New("主机已归档，不能为其签发放行"))
		return
	}
	verbs, err := store.NormalizeDestructiveVerbs(in.Verbs)
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if utf8.RuneCountInString(reason) > maxGrantReasonRunes {
		apiError(w, http.StatusBadRequest, errors.New("放行原因最多 200 个字符"))
		return
	}
	grant, err := a.Store.CreateDestructiveGrant(r.Context(), in.TokenID, in.HostID, verbs, reason, time.Now().Unix())
	if err != nil {
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	jsonOut(w, http.StatusCreated, grant)
}

func (a *API) extendDestructiveGrant(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	grant, err := a.Store.ExtendDestructiveGrant(r.Context(), id, time.Now().Unix())
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, store.ErrDestructiveGrantNotFound):
			status = http.StatusNotFound
		case errors.Is(err, store.ErrDestructiveGrantExpired),
			errors.Is(err, store.ErrDestructiveGrantRevoked),
			errors.Is(err, store.ErrDestructiveGrantMax):
			status = http.StatusConflict
		}
		apiError(w, status, err)
		return
	}
	jsonOut(w, http.StatusOK, grant)
}

func (a *API) revokeDestructiveGrant(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	if err := a.Store.RevokeDestructiveGrant(r.Context(), id, time.Now().Unix()); err != nil {
		if errors.Is(err, store.ErrDestructiveGrantNotFound) {
			apiError(w, http.StatusNotFound, err)
			return
		}
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
