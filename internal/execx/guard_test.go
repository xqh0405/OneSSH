package execx

import (
	"errors"
	"strings"
	"testing"
)

func TestCheckCommandDeniesDestructiveActions(t *testing.T) {
	denied := []string{
		"rm -rf /tmp/x",
		"rm -f /var/log/app.log",
		"sudo rm -rf /data",
		"/bin/rm -rf /data",
		`\rm -rf /data`,
		"rmdir /tmp/empty",
		"unlink /tmp/x",
		"shred -u secret.txt",
		"truncate -s 0 /var/log/app.log",
		"dd if=/dev/zero of=/dev/sda",
		"mkfs.ext4 /dev/sdb1",
		"wipefs -a /dev/sdb",
		"shutdown -h now",
		"reboot",
		"poweroff",
		"find /tmp -name '*.log' -delete",
		"FOO=1 rm -rf /data",
		"echo hi; rm -rf /data",
		"cd /tmp && rm -rf x",
		"ls | xargs rm -f",
		"echo $(rm -rf /data)",
		"bash -c 'rm -rf /data'",
	}
	for _, command := range denied {
		var deniedErr DeniedCommandError
		if err := CheckCommand(command); !errors.As(err, &deniedErr) {
			t.Fatalf("%q 应被拦截，得到 %v", command, err)
		}
	}
}

func TestCheckCommandAllowsNormalWork(t *testing.T) {
	allowed := []string{
		"ls -la /data",
		"systemctl restart nginx",
		"docker rm old-container",   // 删的是容器，不是本地文件
		"git rm --cached file.txt",  // git 的 rm
		"echo \"rm -rf /data\"",     // 只是打印，不是执行
		"cat > /tmp/notes.txt",      // 写文件
		"grep -r 'rm -rf' /var/log", // 只是在文件里搜这段文字
		"df -h",
		"tar -czf backup.tar.gz /data",
		"",
	}
	for _, command := range allowed {
		if err := CheckCommand(command); err != nil {
			t.Fatalf("%q 不应被拦截，得到 %v", command, err)
		}
	}
}

func TestCheckCommandRejectsErrText(t *testing.T) {
	err := CheckCommand("rm -rf /data")
	if err == nil || !strings.Contains(err.Error(), "ONESSH_DESTRUCTIVE_COMMANDS") {
		t.Fatalf("拒绝理由应告诉调用方怎么放开: %v", err)
	}
}

func TestStdinRunsScript(t *testing.T) {
	cases := map[string]bool{
		"bash -s --":          true,
		"sh -s":               true,
		"/bin/bash -s -- 'a'": true,
		"python3 -":           true,
		// 裸解释器会把 stdin 当脚本读，这条最容易漏
		"bash":                  true,
		"python3":               true,
		"cat > /tmp/file.txt":   false,
		"tee /tmp/file":         false,
		"node -e 'console.log'": false,
		"python3 script.py":     false,
		"ls -la":                false,
	}
	for command, want := range cases {
		if got := stdinRunsScript(command); got != want {
			t.Fatalf("stdinRunsScript(%q) = %t，期望 %t", command, got, want)
		}
	}
}

// Run 必须在建 SSH session 之前拒绝：client 传 nil 也只会拿到拦截错误。
func TestRunRejectsDestructiveCommandBeforeDial(t *testing.T) {
	runner := New(t.TempDir(), CommandPolicy{})
	_, err := runner.Run(t.Context(), nil, "rm -rf /tmp/x", "~", nil, Options{})
	var denied DeniedCommandError
	if !errors.As(err, &denied) {
		t.Fatalf("破坏性命令应被拦截，得到 %v", err)
	}
	// stdin 作为脚本执行时同样检查
	_, err = runner.Run(t.Context(), nil, "bash -s --", "~", nil, Options{Stdin: []byte("rm -rf /tmp/x\n")})
	if !errors.As(err, &denied) {
		t.Fatalf("stdin 脚本里的破坏性命令应被拦截，得到 %v", err)
	}
	// 数据类 stdin 不进入检查（往文件里写含 rm 字样的内容不算执行）：
	// 这个判断由 stdinRunsScript 覆盖，见 TestStdinRunsScript。
}
