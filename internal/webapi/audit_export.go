package webapi

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"onessh/internal/store"
)

// maxAuditExportRows 是单次导出的行数上限。导出是流式的，但总得有个边界：
// 没有上限时一次请求就能把整张审计表读出来，既是内存压力也是批量外泄的方便之门。
const maxAuditExportRows = 100_000

// auditExportPageSize 是游标分页的每页行数，与 UI 列表的默认页大小一致。
const auditExportPageSize = 500

// auditFilter 是列表与导出共用的筛选条件。两处各写一遍解析迟早会走样，
// 比如导出漏了 ok 条件，用户就会拿到一份「看起来对但多出记录」的审计。
type auditFilter struct {
	Tokens []int64
	Hosts  []string
	Tools  []string
	OK     *bool
	Before int64
}

func parseAuditFilter(query url.Values) (auditFilter, error) {
	var filter auditFilter
	tokenValues, err := auditFilterValues("令牌", query["token"])
	if err != nil {
		return filter, err
	}
	filter.Tokens = make([]int64, 0, len(tokenValues))
	for _, value := range tokenValues {
		id, parseErr := strconv.ParseInt(value, 10, 64)
		if parseErr != nil {
			return filter, parseErr
		}
		filter.Tokens = append(filter.Tokens, id)
	}
	if filter.Hosts, err = auditFilterValues("主机", query["host"]); err != nil {
		return filter, err
	}
	if filter.Tools, err = auditFilterValues("工具", query["tool"]); err != nil {
		return filter, err
	}
	if raw := query.Get("before"); raw != "" {
		if filter.Before, err = strconv.ParseInt(raw, 10, 64); err != nil {
			return filter, fmt.Errorf("before 必须是整数")
		}
	}
	if query.Get("ok") != "" {
		value, parseErr := strconv.ParseBool(query.Get("ok"))
		if parseErr != nil {
			return filter, parseErr
		}
		filter.OK = &value
	}
	return filter, nil
}

// auditExport 把审计导出成 CSV（默认）或 JSON，筛选条件与列表接口一致。
//
// 用 id 游标分页拉取而不是一次 SELECT 全表：审计表可能上百万行，
// 一次性读进内存会把导出变成一次自伤。
func (a *API) auditExport(w http.ResponseWriter, r *http.Request) {
	filter, err := parseAuditFilter(r.URL.Query())
	if err != nil {
		apiError(w, http.StatusBadRequest, err)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "json" {
		apiError(w, http.StatusBadRequest, errors.New("format 只支持 csv 或 json"))
		return
	}

	stamp := time.Now().Format("20060102-150405")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="onessh-audit-%s.%s"`, stamp, format))
	w.Header().Set("Cache-Control", "no-store")
	// 上限必须在写响应体之前声明：响应头一旦发出，后面再 Set 就是空的。
	// 客户端拿到满额导出时，用返回的 id 配合 before 游标继续翻页。
	w.Header().Set("X-OnesSH-Export-Limit", strconv.Itoa(maxAuditExportRows))

	var writer *csv.Writer
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		writer = csv.NewWriter(w)
		// Excel 会把 =/+/-/@ 开头的单元格当公式执行。审计里的命令与参数是外部可控的，
		// 导出后被人用表格软件打开就是一条现成的注入路径。
		if err = writer.Write([]string{"id", "time", "source", "tool", "host", "token", "ok", "exit_code", "duration_ms", "bytes_out", "params"}); err != nil {
			return
		}
	} else {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("["))
	}

	exported := 0
	before := filter.Before
	for exported < maxAuditExportRows {
		batch, listErr := a.Store.ListAudit(r.Context(), filter.Tokens, filter.Hosts, filter.Tools, filter.OK, before, auditExportPageSize)
		if listErr != nil {
			// 已经开始写响应了，无法再改状态码；记一条日志并把错误塞进 JSON 尾部会破坏格式，
			// 所以直接结束，客户端看到的是截断的导出。
			return
		}
		if len(batch) == 0 {
			break
		}
		for _, item := range batch {
			if exported >= maxAuditExportRows {
				break
			}
			if format == "csv" {
				if err = writer.Write(auditCSVRow(item)); err != nil {
					return
				}
			} else {
				payload, marshalErr := json.Marshal(auditExportItem(item))
				if marshalErr != nil {
					return
				}
				if exported > 0 {
					_, _ = w.Write([]byte(","))
				}
				_, _ = w.Write(payload)
			}
			exported++
		}
		before = batch[len(batch)-1].ID
		if len(batch) < auditExportPageSize {
			break
		}
	}
	if format == "csv" {
		writer.Flush()
		return
	}
	_, _ = w.Write([]byte("]"))
}

// auditCSVRow 把一条审计摊平成 CSV 行。空值用空串而不是 "<nil>"，方便表格软件统计。
func auditCSVRow(item store.Audit) []string {
	host, token := "", ""
	if item.Host.Valid {
		host = item.Host.String
	}
	if item.TokenName.Valid {
		token = item.TokenName.String
	}
	exitCode := ""
	if item.ExitCode.Valid {
		exitCode = strconv.FormatInt(item.ExitCode.Int64, 10)
	}
	return []string{
		strconv.FormatInt(item.ID, 10),
		time.UnixMilli(item.Ts).Format(time.RFC3339),
		csvSafe(item.Source),
		csvSafe(item.Tool),
		csvSafe(host),
		csvSafe(token),
		strconv.FormatBool(item.OK),
		exitCode,
		strconv.FormatInt(item.DurationMS, 10),
		strconv.FormatInt(item.BytesOut, 10),
		csvSafe(item.ParamsJSON),
	}
}

// csvSafe 给可能被表格软件当公式的单元格加一个前导单引号。
func csvSafe(value string) string {
	if value == "" {
		return value
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	}
	return value
}

// auditExportItem 是 JSON 导出的单条记录：字段名与列表接口保持一致，前端可直接复用类型。
type auditExportItemJSON struct {
	ID         int64  `json:"ID"`
	Ts         int64  `json:"Ts"`
	Source     string `json:"Source"`
	Tool       string `json:"Tool"`
	Host       string `json:"Host"`
	TokenName  string `json:"TokenName"`
	OK         bool   `json:"OK"`
	ExitCode   *int64 `json:"ExitCode"`
	DurationMS int64  `json:"DurationMS"`
	BytesOut   int64  `json:"BytesOut"`
	ParamsJSON string `json:"ParamsJSON"`
}

func auditExportItem(item store.Audit) auditExportItemJSON {
	out := auditExportItemJSON{
		ID: item.ID, Ts: item.Ts, Source: item.Source, Tool: item.Tool,
		OK: item.OK, DurationMS: item.DurationMS, BytesOut: item.BytesOut, ParamsJSON: item.ParamsJSON,
	}
	if item.Host.Valid {
		out.Host = item.Host.String
	}
	if item.TokenName.Valid {
		out.TokenName = item.TokenName.String
	}
	if item.ExitCode.Valid {
		code := item.ExitCode.Int64
		out.ExitCode = &code
	}
	return out
}
