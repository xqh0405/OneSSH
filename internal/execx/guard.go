package execx

import (
	"context"
	"fmt"
	"path"
	"strings"
)

// 破坏性命令拦截。
//
// 这是**误操作护栏，不是安全边界**：一个铁了心的人可以用 base64、变量拼接、
// 或者把命令写进文件再执行来绕开文本匹配。它要挡的是「模型顺手 rm -rf 了生产目录」
// 这类事故，并让这类动作至少撞到一次明确的拒绝，而不是静默执行。
//
// 只收三类：删文件、毁数据与磁盘、停机重启。拉得过宽会把正常运维挡在门外，
// 结果是有人直接关掉这个开关，护栏反而失效。

// destructiveVerbs 是出现在命令位置即拒绝的动词。
var destructiveVerbs = map[string]struct{}{
	// 删文件
	"rm": {}, "rmdir": {}, "unlink": {}, "shred": {}, "truncate": {}, "srm": {},
	// 毁磁盘 / 文件系统
	"dd": {}, "wipefs": {}, "mkswap": {}, "fdisk": {}, "parted": {}, "sgdisk": {}, "blkdiscard": {},
	// 停机
	"shutdown": {}, "reboot": {}, "halt": {}, "poweroff": {},
}

// commandWrappers 出现在命令位置之前、需要跳过才能看到真正命令的词。
// xargs 也算：`xargs rm` 里的 rm 依然会删文件。
var commandWrappers = map[string]struct{}{
	"sudo": {}, "doas": {}, "env": {}, "command": {}, "builtin": {}, "nohup": {},
	"time": {}, "nice": {}, "ionice": {}, "stdbuf": {}, "exec": {}, "xargs": {},
	"watch": {}, "then": {}, "else": {}, "do": {},
}

// interpreters 是「用 -c / -e 直接执行字符串」或「从 stdin 读脚本」的解释器。
var interpreters = map[string]struct{}{
	"bash": {}, "sh": {}, "dash": {}, "zsh": {}, "ksh": {}, "ash": {},
	"python": {}, "python3": {}, "node": {}, "perl": {}, "ruby": {},
}

// DeniedCommandError 表示命令被破坏性护栏拦下。Verbs 是命令里全部未获放行的动词，
// Verb 保留为第一个动词以兼容既有调用方与界面。
type DeniedCommandError struct {
	Verb  string
	Verbs []string
}

func formatVerbs(verbs []string) string {
	if len(verbs) == 0 || (len(verbs) == 1 && verbs[0] == "") {
		return "（未知）"
	}
	quoted := make([]string, 0, len(verbs))
	for _, verb := range verbs {
		quoted = append(quoted, fmt.Sprintf("%q", verb))
	}
	return strings.Join(quoted, "、")
}

func (e DeniedCommandError) Error() string {
	verbs := e.Verbs
	if len(verbs) == 0 {
		verbs = []string{e.Verb}
	}
	return fmt.Sprintf("命令包含破坏性操作 %s，已被网关拦截；确需执行请由管理员在控制台为当前令牌与主机签发限时放行", formatVerbs(verbs))
}

// ApprovalRequiredError 表示被拦截的调用已经生成待审批单，管理员批准后重新发起即可。
type ApprovalRequiredError struct {
	ApprovalID int64
	Verbs      []string
}

func (e ApprovalRequiredError) Error() string {
	return fmt.Sprintf("命令包含破坏性操作 %s，已被网关拦截并生成审批单 #%d；请管理员在控制台「临时放行」页批准后重新发起该命令", formatVerbs(e.Verbs), e.ApprovalID)
}

// CommandPolicy 控制破坏性命令护栏。零值即「拦截」——默认从严。
type CommandPolicy struct {
	// AllowDestructive 为 true 时关闭拦截，交给调用方自己负责。
	AllowDestructive bool
	// AllowVerb 决定某个被命中的破坏性动词是否放行（例如命中了有效的限时放行条）。
	// 未设置或返回 false 一律拦截；回调只应按「令牌 + 主机 + 动词」做精确匹配。
	AllowVerb func(ctx context.Context, verb string) bool
	// OnBlocked 在命令因存在未放行动词被拦截时调用，返回值作为错误交给调用方。
	// 上层用它生成待审批单并返回 ApprovalRequiredError；未设置时返回 DeniedCommandError。
	OnBlocked func(ctx context.Context, command string, verbs []string) error
}

// grantScopeKey 保存一次远端执行对应的调用方作用域（令牌 + 主机）。
// 放行条按这个作用域匹配；内部维护命令没有作用域，因此不受放行条影响。
type grantScopeKey struct{}

type GrantScope struct {
	TokenID int64
	HostID  int64
	// Tool 是触发这次执行的 MCP 工具名，只用于审批单与界面展示。
	Tool string
}

// WithGrantScope 把令牌与主机放进上下文，供破坏性护栏查询限时放行条。
func WithGrantScope(ctx context.Context, tokenID, hostID int64) context.Context {
	return context.WithValue(ctx, grantScopeKey{}, GrantScope{TokenID: tokenID, HostID: hostID})
}

// WithGrantTool 给已有的放行作用域补上工具名；没有作用域时原样返回 ctx。
func WithGrantTool(ctx context.Context, tool string) context.Context {
	scope, ok := ctx.Value(grantScopeKey{}).(GrantScope)
	if !ok {
		return ctx
	}
	scope.Tool = tool
	return context.WithValue(ctx, grantScopeKey{}, scope)
}

// GrantScopeFromContext 取当前执行的作用域；缺少任一字段都按无作用域处理。
func GrantScopeFromContext(ctx context.Context) (GrantScope, bool) {
	scope, ok := ctx.Value(grantScopeKey{}).(GrantScope)
	if !ok || scope.TokenID <= 0 || scope.HostID <= 0 {
		return GrantScope{}, false
	}
	return scope, true
}

// CheckCommand 检查命令文本里是否出现删除文件、毁磁盘或停机的动作。
func CheckCommand(command string) error {
	verbs := collectCommandVerbs(command, 0)
	if len(verbs) == 0 {
		return nil
	}
	return DeniedCommandError{Verb: verbs[0], Verbs: verbs}
}

// collectCommandVerbs 按命令出现顺序收集全部破坏性动词（去重）。
// 之前只返回第一个命中的动词，复合命令生成审批单时会漏掉后面的动作，所以改成一次收全。
func collectCommandVerbs(command string, depth int) []string {
	if depth > 3 {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(verb string) {
		if _, dup := seen[verb]; dup {
			return
		}
		seen[verb] = struct{}{}
		out = append(out, verb)
	}
	for _, segment := range splitShellSegments(command) {
		fields := strings.Fields(segment)
		if len(fields) == 0 {
			continue
		}
		index := 0
		// 跳过包装词与环境变量赋值（FOO=1 rm ...）
		for index < len(fields) {
			token := normalizeCommandToken(fields[index])
			if _, ok := commandWrappers[token]; ok {
				index++
				continue
			}
			if strings.Contains(token, "=") && !strings.HasPrefix(token, "/") {
				index++
				continue
			}
			break
		}
		if index >= len(fields) {
			continue
		}
		verb := normalizeCommandToken(fields[index])
		args := fields[index+1:]
		if _, denied := destructiveVerbs[verb]; denied {
			add(verb)
		}
		// mkfs.ext4 / mkfs.xfs 这类都算
		if strings.HasPrefix(verb, "mkfs") {
			add(verb)
		}
		// find 本身不删，带上 -delete 才删
		if verb == "find" {
			for _, arg := range args {
				if arg == "-delete" {
					add("find -delete")
				}
			}
		}
		// 解释器把字符串当脚本执行：内容要按命令再查一遍。
		if _, isInterpreter := interpreters[verb]; isInterpreter {
			if payload, ok := interpreterPayload(args); ok {
				for _, nested := range collectCommandVerbs(payload, depth+1) {
					add(nested)
				}
			}
		}
	}
	return out
}

// collectDeniedVerbs 先收集全部破坏性动词，再逐个询问放行回调；返回未被放行的部分。
func collectDeniedVerbs(ctx context.Context, command string, depth int, allow func(context.Context, string) bool) []string {
	verbs := collectCommandVerbs(command, depth)
	if allow == nil {
		return verbs
	}
	out := make([]string, 0, len(verbs))
	for _, verb := range verbs {
		if !allow(ctx, verb) {
			out = append(out, verb)
		}
	}
	return out
}

// interpreterPayload 取出 `bash -c '...'` / `python -c '...'` / `node -e '...'` 的脚本内容。
func interpreterPayload(args []string) (string, bool) {
	for i, arg := range args {
		if arg != "-c" && arg != "-e" {
			continue
		}
		if i+1 >= len(args) {
			return "", false
		}
		// 用 Fields 切过之后，带引号的脚本只剩第一段；把剩余部分接回来。
		payload := strings.Join(args[i+1:], " ")
		return strings.Trim(payload, `'"`), true
	}
	return "", false
}

// stdinRunsScript 判断 stdin 会不会被当成脚本执行。
//
// 三种形态：`bash -s`、`python -`、以及**不带参数的 `bash`**——最后这种最容易漏：
// stdin 不是终端时，裸 bash 会把 stdin 当脚本读。
// 其余情况 stdin 是数据（`cat > file`），拿去匹配命令会误伤。
func stdinRunsScript(command string) bool {
	segments := splitShellSegments(command)
	if len(segments) == 0 {
		return false
	}
	fields := strings.Fields(segments[len(segments)-1])
	if len(fields) == 0 {
		return false
	}
	verb := normalizeCommandToken(fields[0])
	if _, ok := interpreters[verb]; !ok {
		return false
	}
	args := fields[1:]
	for _, arg := range args {
		// -c / -e 执行的是字符串，不读 stdin
		if arg == "-c" || arg == "-e" {
			return false
		}
	}
	if len(args) == 0 {
		return true
	}
	for _, arg := range args {
		if arg == "-s" || arg == "-" {
			return true
		}
	}
	return false
}

// splitShellSegments 按未加引号的语句与管道分隔符切分命令。
// 引号内的分隔符不切：`echo "a; b"` 是一段，不是两段。
func splitShellSegments(command string) []string {
	var (
		segments []string
		current  strings.Builder
		quote    rune
		escaped  bool
	)
	flush := func() {
		if text := strings.TrimSpace(current.String()); text != "" {
			segments = append(segments, text)
		}
		current.Reset()
	}
	for _, char := range command {
		switch {
		case escaped:
			current.WriteRune(char)
			escaped = false
		case char == '\\' && quote != '\'':
			current.WriteRune(char)
			escaped = true
		case quote != 0:
			current.WriteRune(char)
			if char == quote {
				quote = 0
			}
		case char == '\'' || char == '"':
			current.WriteRune(char)
			quote = char
		case char == ';' || char == '\n' || char == '&' || char == '|' ||
			char == '(' || char == ')' || char == '`':
			flush()
		default:
			current.WriteRune(char)
		}
	}
	flush()
	return segments
}

// normalizeCommandToken 去掉引号与反斜杠、取 basename，得到真正的命令名。
// 这样 `\rm`、`"/bin/rm"`、`/usr/bin/rm` 都会归一到 `rm`。
func normalizeCommandToken(token string) string {
	token = strings.TrimSpace(token)
	token = strings.Trim(token, `'"`)
	for strings.HasPrefix(token, `\`) {
		token = token[1:]
	}
	// `sudo` 之后可能跟 `--` 或选项
	if strings.HasPrefix(token, "-") && token != "-" {
		return token
	}
	token = strings.TrimSuffix(token, "?")
	return path.Base(token)
}
