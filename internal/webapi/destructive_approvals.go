package webapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"onessh/internal/store"
)

func (a *API) destructiveApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiError(w, http.StatusMethodNotAllowed, errors.New("method not allowed"))
		return
	}
	list, err := a.Store.ListPendingDestructiveApprovals(r.Context(), time.Now().Unix())
	if err != nil {
		apiError(w, http.StatusInternalServerError, err)
		return
	}
	jsonOut(w, http.StatusOK, list)
}

func (a *API) approveDestructiveApproval(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	var in struct {
		Minutes int64 `json:"minutes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	if in.Minutes == 0 {
		in.Minutes = store.DestructiveApprovalMinMinutes
	}
	approval, grant, err := a.Store.ApproveDestructiveApproval(r.Context(), id, in.Minutes, time.Now().Unix())
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, store.ErrDestructiveApprovalNotFound):
			status = http.StatusNotFound
		case errors.Is(err, store.ErrDestructiveApprovalExpired),
			errors.Is(err, store.ErrDestructiveApprovalDecided):
			status = http.StatusConflict
		case errors.Is(err, store.ErrDestructiveApprovalDuration):
			status = http.StatusBadRequest
		}
		apiError(w, status, err)
		return
	}
	jsonOut(w, http.StatusOK, map[string]any{"approval": approval, "grant": grant})
}

func (a *API) rejectDestructiveApproval(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r, "id")
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	approval, err := a.Store.RejectDestructiveApproval(r.Context(), id, time.Now().Unix())
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, store.ErrDestructiveApprovalNotFound):
			status = http.StatusNotFound
		case errors.Is(err, store.ErrDestructiveApprovalExpired),
			errors.Is(err, store.ErrDestructiveApprovalDecided):
			status = http.StatusConflict
		}
		apiError(w, status, err)
		return
	}
	jsonOut(w, http.StatusOK, approval)
}
