package mcpserver

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"onessh/internal/execx"
	"onessh/internal/store"
)

// maxScript 限制单个脚本正文，具体数值由 store 定义，MCP 与 REST 共用同一上限。
const maxScript = store.MaxScriptBytes

type ScriptSaveInput struct {
	Name        string `json:"name" jsonschema:"脚本名，网关内唯一，允许 1-64 位字母、数字与 _ . -；同名会更新正文并保留 id"`
	Content     string `json:"content" jsonschema:"脚本正文，由 script_run 通过 stdin 执行；不要写明文密码，脚本库是明文存储"`
	Description string `json:"description,omitempty" jsonschema:"一句话说明用途，script_list 会返回它"`
}
type ScriptSaveOutput struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Created bool   `json:"created"`
	Bytes   int64  `json:"bytes"`
}

type ScriptListInput struct {
	Limit  int `json:"limit,omitempty" jsonschema:"返回条数，默认 50，上限 200"`
	Offset int `json:"offset,omitempty" jsonschema:"分页偏移量，默认 0"`
}

// scriptSummary 在存储层概览上补一个 editable：调用方据此知道哪几份自己有权改，
// 不必先去撞一次拒绝。
type scriptSummary struct {
	store.ScriptSummary
	Editable bool `json:"editable"`
}
type ScriptListOutput struct {
	Scripts []scriptSummary `json:"scripts"`
}

type ScriptNameInput struct {
	Name string `json:"name" jsonschema:"脚本名，取自 script_list"`
}
type ScriptGetOutput struct {
	Script store.Script `json:"script"`
}
type ScriptDeleteOutput struct {
	Deleted bool `json:"deleted"`
}

type ScriptRunInput struct {
	Host        string            `json:"host" jsonschema:"SSH 主机名，取自 hosts_list"`
	Name        string            `json:"name" jsonschema:"脚本名，取自 script_list 或 script_save"`
	Params      map[string]string `json:"params,omitempty" jsonschema:"替换脚本里的 {{key}} 占位；值原样插入脚本，脚本内需要引号时自己加，不要用不可信输入"`
	Args        []string          `json:"args,omitempty" jsonschema:"追加为解释器的位置参数；会做 shell 转义，脚本里用 $1、$2 或 sys.argv 读取"`
	Interpreter string            `json:"interpreter,omitempty" jsonschema:"执行脚本的解释器，默认按 shebang 推断，没有 shebang 用 bash；只接受可执行文件名或绝对路径"`
	Cwd         string            `json:"cwd,omitempty" jsonschema:"工作目录，默认 ~"`
	TimeoutS    int               `json:"timeout_s,omitempty" jsonschema:"超时秒数，默认 60，上限 600"`
	MaxLines    int               `json:"max_lines,omitempty" jsonschema:"output 返回的最大行数，默认 200；超出部分只在 artifact 中"`
	Tail        bool              `json:"tail,omitempty" jsonschema:"true 返回末尾若干行，默认返回开头若干行"`
}
type ScriptRunOutput struct {
	RunID string `json:"run_id"`
	Name  string `json:"name"`
	execx.Result
}

func (out ScriptRunOutput) auditCommandRunIDs() []string {
	if out.RunID == "" {
		return nil
	}
	return []string{out.RunID}
}

func (out ScriptRunOutput) auditOutcome() (bool, *int64) {
	if out.Timeout || out.ExitCode < 0 {
		return false, nil
	}
	code := int64(out.ExitCode)
	return out.ExitCode == 0, &code
}

func (s *Server) registerScripts() {
	register[ScriptSaveInput, ScriptSaveOutput](s, &mcp.Tool{
		Name:  "script_save",
		Title: "保存运维脚本",
		Description: "把常用运维脚本存进网关脚本库，按 name 覆盖并保留 id；之后用 script_run 一句话执行，不必每次重新生成全文。" +
			"**只能覆盖自己创建的脚本**：管理员维护的脚本与其它令牌创建的脚本在 MCP 侧只读，需要不同逻辑请换一个名字新建。" +
			"脚本正文供 script_run 通过 stdin 执行，解释器按 shebang 推断。" +
			"脚本库与调用参数都会明文进入审计：不要写不可轮换的明文密码或私钥，也不要把凭证放进 params；敏感值改用运行时从受控来源读取（环境变量或凭据文件）。" +
			"单个脚本上限 256KiB；更长的内容请用 file_write 上传成文件。",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: new(true), IdempotentHint: true, OpenWorldHint: new(false)},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ScriptSaveInput) (*mcp.CallToolResult, ScriptSaveOutput, error) {
		out, err := s.scriptSave(ctx, in)
		if err != nil {
			return errorResult(err.Error()), ScriptSaveOutput{}, nil
		}
		return nil, out, nil
	})

	register[ScriptListInput, ScriptListOutput](s, &mcp.Tool{
		Name:  "script_list",
		Title: "列出运维脚本",
		Description: "列出脚本库里已保存的脚本名、说明、字节数与更新时间，按更新时间倒序；不返回正文，要看正文用 script_get。" +
			"每条带 editable：true 表示当前令牌能覆盖或删除它（只有创建者可以）。" +
			"执行脚本前先 list 一次确认名字，避免凭印象拼一个不存在的脚本名。",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(false)},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ScriptListInput) (*mcp.CallToolResult, ScriptListOutput, error) {
		limit := in.Limit
		if limit <= 0 || limit > 200 {
			limit = 50
		}
		offset := in.Offset
		if offset < 0 {
			offset = 0
		}
		scripts, err := s.Store.ListScripts(ctx, limit, offset)
		if err != nil {
			return errorResult(err.Error()), ScriptListOutput{}, nil
		}
		tokenID, _ := tokenIDFromContext(ctx)
		out := make([]scriptSummary, 0, len(scripts))
		for _, script := range scripts {
			out = append(out, scriptSummary{ScriptSummary: script, Editable: scriptWritable(script.OwnerTokenID, tokenID)})
		}
		return nil, ScriptListOutput{Scripts: out}, nil
	})

	register[ScriptNameInput, ScriptGetOutput](s, &mcp.Tool{
		Name:        "script_get",
		Title:       "读取运维脚本",
		Description: "按名字取回脚本正文、说明与时间戳，用于核对已保存的脚本再决定是覆盖还是删除；脚本不存在时直接报错，不会返回空壳。",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: new(false)},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ScriptNameInput) (*mcp.CallToolResult, ScriptGetOutput, error) {
		script, err := s.Store.GetScriptByName(ctx, strings.TrimSpace(in.Name))
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return errorResult(fmt.Sprintf("脚本 %q 不存在，先用 script_list 查看已保存的脚本", in.Name)), ScriptGetOutput{}, nil
			}
			return errorResult(err.Error()), ScriptGetOutput{}, nil
		}
		return nil, ScriptGetOutput{Script: script}, nil
	})

	register[ScriptNameInput, ScriptDeleteOutput](s, &mcp.Tool{
		Name:  "script_delete",
		Title: "删除运维脚本",
		Description: "按名字删除脚本库里的一个脚本；只能删除自己创建的，管理员维护的与其它令牌创建的脚本在 MCP 侧只读。" +
			"删除不可恢复，删除前先用 script_get 核对正文，确认就是那个要删的脚本再调用。",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: new(true), IdempotentHint: true, OpenWorldHint: new(false)},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ScriptNameInput) (*mcp.CallToolResult, ScriptDeleteOutput, error) {
		out, err := s.scriptDelete(ctx, in)
		if err != nil {
			return errorResult(err.Error()), ScriptDeleteOutput{}, nil
		}
		return nil, out, nil
	})

	register[ScriptRunInput, ScriptRunOutput](s, &mcp.Tool{
		Name:  "script_run",
		Title: "执行运维脚本",
		Description: "从脚本库取出脚本，通过 stdin 交给解释器执行，返回 stdout/stderr/退出码，与 exec 同样的输出截断与 artifact 行为。" +
			"解释器按 shebang 推断（没有则 bash），也可用 interpreter 指定；bash/sh 用 -s 执行，python3/node 等用 - 读 stdin。" +
			"cwd 支持绝对路径与 ~ 前缀，默认 ~；args 会做 shell 转义后作为位置参数传入。" +
			"params 以 ONESSH_PARAM_<key> 环境变量传入（**不做文本替换**），脚本里用 $ONESSH_PARAM_<key> 读取；必需参数建议写成 ${ONESSH_PARAM_x:?缺少参数 x}，缺了会直接失败。值不进入脚本文本，因此不存在引号、$、反引号被二次解释的问题。" +
			"脚本跑起来等价于 exec，破坏性操作仍要先确认真实状态。",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: new(true), IdempotentHint: false, OpenWorldHint: new(true)},
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in ScriptRunInput) (*mcp.CallToolResult, ScriptRunOutput, error) {
		h, err := AuthorizedHost(ctx, in.Host)
		if err != nil {
			return errorResult(err.Error()), ScriptRunOutput{}, nil
		}
		if p, ok := FromContext(ctx); ok {
			// 脚本正文走 stdin 交给解释器，护栏在 execx.Run 里按此作用域查询放行条与生成审批单。
			ctx = execx.WithGrantScope(ctx, p.Token.ID, h.ID)
			ctx = execx.WithGrantTool(ctx, "script_run")
		}
		name := strings.TrimSpace(in.Name)
		script, err := s.Store.GetScriptByName(ctx, name)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return errorResult(fmt.Sprintf("脚本 %q 不存在，先用 script_list 查看已保存的脚本", name)), ScriptRunOutput{}, nil
			}
			return nil, ScriptRunOutput{}, err
		}
		// 参数以环境变量传入，不做文本替换：值永远不会进入脚本正文，
		// 也就不存在引号、$、反引号被二次解释的问题（提示注入到 RCE 的那条路）。
		params, err := paramsToEnv(in.Params)
		if err != nil {
			return errorResult(err.Error()), ScriptRunOutput{}, nil
		}
		body := script.Content
		interpreter, err := scriptInterpreter(script.Content, in.Interpreter)
		if err != nil {
			return errorResult(err.Error()), ScriptRunOutput{}, nil
		}
		command := scriptCommand(interpreter, in.Args)
		cwd := strings.TrimSpace(in.Cwd)
		if cwd == "" {
			cwd = "~"
		}
		// 远端把 cwd 用单引号交给 shell（cd '~' 不展开），所以 ~ 前缀必须先换成绝对路径，
		// 否则脚本会静默回落到家目录，在错误的位置执行。
		cwd, err = s.Files.ResolveHome(ctx, in.Host, cwd)
		if err != nil {
			return errorResult(fmt.Sprintf("解析工作目录失败: %v", err)), ScriptRunOutput{Name: name}, nil
		}
		timeout := in.TimeoutS
		if timeout <= 0 {
			timeout = 60
		}
		if timeout > 600 {
			timeout = 600
		}
		max := in.MaxLines
		if max <= 0 {
			max = 200
		}
		// 命令记录带上脚本名，才能回答「谁在哪台机跑了哪个脚本」；真正执行的仍然只有 command。
		run, err := s.startCommandRun(ctx, "script_run", h, fmt.Sprintf("script:%s %s", name, command), cwd, "")
		if err != nil {
			return nil, ScriptRunOutput{}, err
		}
		client, err := s.Pool.Get(ctx, in.Host)
		if err != nil {
			if finishErr := s.finishCommandRun(ctx, run, execx.Result{}, err); finishErr != nil {
				return nil, ScriptRunOutput{RunID: run.ID, Name: name}, finishErr
			}
			return errorResult(err.Error()), ScriptRunOutput{RunID: run.ID, Name: name}, nil
		}
		publisher := newCommandOutputPublisher(s, run)
		res, err := s.Exec.Run(ctx, client, command, cwd, params, execx.Options{
			Timeout: time.Duration(timeout) * time.Second, MaxLines: max, Tail: in.Tail,
			CaptureID: run.ID, OnOutput: publisher.Publish, Stdin: []byte(body),
		})
		publisher.Finish()
		if finishErr := s.finishCommandRun(ctx, run, res, err); finishErr != nil {
			return nil, ScriptRunOutput{RunID: run.ID, Name: name, Result: res}, finishErr
		}
		if err != nil {
			return errorResult(err.Error()), ScriptRunOutput{RunID: run.ID, Name: name, Result: res}, nil
		}
		return nil, ScriptRunOutput{RunID: run.ID, Name: name, Result: res}, nil
	})
}

// tokenIDFromContext 取当前 Bearer 令牌的 id。没有身份时返回 ok=false，
// 脚本的写操作据此 fail-closed：宁可拒绝，也不在无主的身份下改动共享资产。
func tokenIDFromContext(ctx context.Context) (int64, bool) {
	p, ok := FromContext(ctx)
	if !ok || p.Token.ID == 0 {
		return 0, false
	}
	return p.Token.ID, true
}

// scriptWritable 判断这个令牌能否覆盖或删除该脚本：只有创建者可以。
// 管理员创建的（owner 为空）与升级前遗留的共享脚本对 MCP 一律只读——
// 否则任一令牌都能覆盖管理员常用脚本，等别的令牌在别的机器上 script_run 时执行它的代码。
func scriptWritable(owner sql.NullInt64, tokenID int64) bool {
	return tokenID != 0 && owner.Valid && owner.Int64 == tokenID
}

func scriptOwnerError(name string, owner sql.NullInt64, tokenID int64) error {
	if scriptWritable(owner, tokenID) {
		return nil
	}
	if !owner.Valid {
		return fmt.Errorf("脚本 %q 由管理员维护，MCP 侧只读：要保留自己的版本请换一个名字新建", name)
	}
	return fmt.Errorf("脚本 %q 属于其它令牌，MCP 侧只读：要保留自己的版本请换一个名字新建", name)
}

func (s *Server) scriptSave(ctx context.Context, in ScriptSaveInput) (ScriptSaveOutput, error) {
	tokenID, ok := tokenIDFromContext(ctx)
	if !ok {
		return ScriptSaveOutput{}, toolError("unauthorized")
	}
	name := strings.TrimSpace(in.Name)
	if err := store.ValidateScriptName(name); err != nil {
		return ScriptSaveOutput{}, err
	}
	if strings.TrimSpace(in.Content) == "" {
		return ScriptSaveOutput{}, errors.New("content 不能为空")
	}
	if len(in.Content) > maxScript {
		return ScriptSaveOutput{}, fmt.Errorf("脚本超过 %d 字节上限，请用 file_write 上传成文件", maxScript)
	}
	existing, err := s.Store.GetScriptByName(ctx, name)
	switch {
	case err == nil:
		// 已存在：先判定归属，给出能看懂的拒绝理由；真正的防并发覆盖在存储层。
		if ownerErr := scriptOwnerError(existing.Name, existing.OwnerTokenID, tokenID); ownerErr != nil {
			return ScriptSaveOutput{}, ownerErr
		}
	case errors.Is(err, sql.ErrNoRows):
		// 新建，归当前令牌
	default:
		return ScriptSaveOutput{}, err
	}
	script, created, err := s.Store.SaveScript(ctx, store.ScriptSave{
		Name:         name,
		Description:  strings.TrimSpace(in.Description),
		Content:      in.Content,
		OwnerTokenID: tokenID,
		Now:          time.Now().Unix(),
	})
	if errors.Is(err, store.ErrScriptNotOwned) {
		// 预检查与写入之间脚本被别的令牌抢先创建：用最新归属重新生成提示。
		if current, getErr := s.Store.GetScriptByName(ctx, name); getErr == nil {
			return ScriptSaveOutput{}, scriptOwnerError(current.Name, current.OwnerTokenID, tokenID)
		}
		return ScriptSaveOutput{}, err
	}
	if err != nil {
		return ScriptSaveOutput{}, err
	}
	return ScriptSaveOutput{ID: script.ID, Name: script.Name, Created: created, Bytes: int64(len(in.Content))}, nil
}

func (s *Server) scriptDelete(ctx context.Context, in ScriptNameInput) (ScriptDeleteOutput, error) {
	tokenID, ok := tokenIDFromContext(ctx)
	if !ok {
		return ScriptDeleteOutput{}, toolError("unauthorized")
	}
	name := strings.TrimSpace(in.Name)
	script, err := s.Store.GetScriptByName(ctx, name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ScriptDeleteOutput{}, fmt.Errorf("脚本 %q 不存在", name)
		}
		return ScriptDeleteOutput{}, err
	}
	if ownerErr := scriptOwnerError(script.Name, script.OwnerTokenID, tokenID); ownerErr != nil {
		return ScriptDeleteOutput{}, ownerErr
	}
	if err = s.Store.DeleteScript(ctx, script.ID); err != nil {
		return ScriptDeleteOutput{}, err
	}
	return ScriptDeleteOutput{Deleted: true}, nil
}

// scriptParamKey 限定参数名：最终会拼成 ONESSH_PARAM_<key> 环境变量名，
// 而环境变量名会被裸拼进远端脚本（只有值走转义），所以这里必须严格。
var scriptParamKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// paramsToEnv 把脚本参数折成环境变量 ONESSH_PARAM_<key>。
//
// 不做文本替换是刻意的：替换意味着把值塞进脚本正文，引号、$、反引号都会被 shell
// 二次解释——只要模型把远端读回的不可信文本当参数传进来，那就是一条现成的命令注入。
// 走环境变量后值只经过 SHQ 转义，脚本正文保持原样。
func paramsToEnv(params map[string]string) (map[string]string, error) {
	if len(params) == 0 {
		return nil, nil
	}
	env := make(map[string]string, len(params))
	for key, value := range params {
		if !scriptParamKey.MatchString(key) {
			return nil, fmt.Errorf("参数名 %q 不合法：只允许字母、数字与下划线，且不能以数字开头", key)
		}
		env["ONESSH_PARAM_"+key] = value
	}
	return env, nil
}

// interpreterPattern 只允许可执行文件名或绝对路径，挡住把选项或 shell 元字符当解释器传进来。
var interpreterPattern = regexp.MustCompile(`^[A-Za-z0-9_./+-]+$`)

// scriptInterpreter 决定执行用哪个解释器：显式指定优先，其次 shebang，最后 bash。
// shebang 只取解释器本身，附带的参数（如 env python3 -u）忽略。
func scriptInterpreter(content, override string) (string, error) {
	if name := strings.TrimSpace(override); name != "" {
		if !interpreterPattern.MatchString(name) || strings.HasPrefix(name, "-") {
			return "", fmt.Errorf("interpreter %q 不合法：只允许可执行文件名或绝对路径", name)
		}
		return name, nil
	}
	first, _, _ := strings.Cut(content, "\n")
	if strings.HasPrefix(first, "#!") {
		fields := strings.Fields(strings.TrimPrefix(first, "#!"))
		if len(fields) > 0 {
			candidate := fields[0]
			if path.Base(candidate) == "env" && len(fields) > 1 {
				// env 的选项可能出现在解释器之前（#!/usr/bin/env -S python3 -u）：
				// 跳过 -S / -i 这类无参选项，取第一个真正的程序名。带参选项
				// （env -u NAME、env -C DIR）不在支持范围，会退化成显式的 command not found，
				// 而不是静默用错解释器——为此维护一张选项参数表不划算。
				candidate = ""
				for _, field := range fields[1:] {
					if !strings.HasPrefix(field, "-") {
						candidate = field
						break
					}
				}
			}
			if interpreterPattern.MatchString(candidate) && !strings.HasPrefix(candidate, "-") {
				return candidate, nil
			}
		}
	}
	return "bash", nil
}

// scriptCommand 组装执行命令。bash/sh 这类 shell 用 -s，位置参数必须跟在 -- 之后，
// 否则第一个参数会被当成 $0；其余解释器（python3/node/perl）用 - 从 stdin 读脚本。
func scriptCommand(interpreter string, args []string) string {
	shells := map[string]bool{"bash": true, "sh": true, "dash": true, "zsh": true, "ksh": true, "ash": true}
	parts := []string{interpreter}
	if shells[path.Base(interpreter)] {
		parts = append(parts, "-s", "--")
	} else {
		parts = append(parts, "-")
	}
	for _, arg := range args {
		parts = append(parts, execx.SHQ(arg))
	}
	return strings.Join(parts, " ")
}
