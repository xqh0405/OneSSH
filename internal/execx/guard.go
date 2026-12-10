package execx

import (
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

// DeniedCommandError 表示命令被破坏性护栏拦下。调用方据此给出可读的拒绝理由。
type DeniedCommandError struct {
	Verb string
}

func (e DeniedCommandError) Error() string {
	return fmt.Sprintf("命令包含破坏性操作 %q，已被网关拦截；确需执行请由管理员临时放开 ONESSH_DESTRUCTIVE_COMMANDS", e.Verb)
}

// CommandPolicy 控制破坏性命令护栏。零值即「拦截」——默认从严。
type CommandPolicy struct {
	// AllowDestructive 为 true 时关闭拦截，交给调用方自己负责。
	AllowDestructive bool
}

// CheckCommand 检查命令文本里是否出现删除文件、毁磁盘或停机的动作。
func CheckCommand(command string) error {
	return checkCommand(command, 0)
}

// checkCommand 逐段检查；解释器字符串（bash -c '...'）会递归再查一遍，depth 防无限嵌套。
// 命令替换 $(...) 由 splitShellSegments 切开后自然成为独立的一段，不需要单独处理。
func checkCommand(command string, depth int) error {
	if depth > 3 {
		return nil
	}
	for _, segment := range splitShellSegments(command) {
		if err := checkSegment(segment, depth); err != nil {
			return err
		}
	}
	return nil
}

func checkSegment(segment string, depth int) error {
	fields := strings.Fields(segment)
	if len(fields) == 0 {
		return nil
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
		return nil
	}
	verb := normalizeCommandToken(fields[index])
	args := fields[index+1:]

	if _, denied := destructiveVerbs[verb]; denied {
		return DeniedCommandError{Verb: verb}
	}
	// mkfs.ext4 / mkfs.xfs 这类都算
	if strings.HasPrefix(verb, "mkfs") {
		return DeniedCommandError{Verb: verb}
	}
	// find 本身不删，带上 -delete 才删
	if verb == "find" {
		for _, arg := range args {
			if arg == "-delete" {
				return DeniedCommandError{Verb: "find -delete"}
			}
		}
	}
	// 解释器把字符串当脚本执行：内容要按命令再查一遍。
	if _, isInterpreter := interpreters[verb]; isInterpreter {
		if payload, ok := interpreterPayload(args); ok {
			if err := checkCommand(payload, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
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
