;(function () {
  "use strict";

  /* 脚本库卡片：script_save / script_list / script_get / script_delete / script_run。
     前四个围着网关里的一条脚本转，卡片的目标是「让你知道库里现在有什么」；
     script_run 是唯一真的连远端执行的一个，结果结构与 exec 一致，因此沿用 exec 的
     说服顺序：先给退出码与输出，再说超时与截断，而不是让读者从一屏日志里自己找结论。 */

  var ui = OneSSH.ui, fmt = OneSSH.fmt, h = OneSSH.h, t = OneSSH.t;

  /* ------------------------------------------------------------------ *
   * 取值：0 字节、退出码 0、deleted=false 都是有效结果，
   * 一律显式判类型，不用 `||` 兜底，否则「空脚本」会被显示成「字段缺失」。
   * ------------------------------------------------------------------ */

  function strOf(value) { return typeof value === "string" ? value : ""; }

  function numOf(value) {
    if (typeof value === "number") return isFinite(value) ? value : null;
    if (typeof value === "string" && value.trim() !== "") {
      var n = Number(value);
      return isFinite(n) ? n : null;
    }
    return null;
  }

  function objOf(value) {
    return value && typeof value === "object" && !Array.isArray(value) ? value : null;
  }

  function argsOf(ctx) { return objOf(ctx && ctx.input) || {}; }

  function hostChip(name) {
    return name ? ui.chip(name, { mono: true, title: t("主机 ", "host ") + name }) : null;
  }

  function records(value) {
    if (!Array.isArray(value)) return [];
    return value.filter(function (item) { return objOf(item) != null; });
  }

  /* 脚本正文按行渲染成终端块。脚本比命令短，默认多展开几行，
     但仍然是折叠的：一张卡片不该把 200 行巡检脚本铺满整屏。 */
  var SCRIPT_FOLD = 16;

  /* ------------------------------------------------------------------ *
   * script_save —— 保存回执
   * ------------------------------------------------------------------ */

  OneSSH.view("script_save", function (data, ctx) {
    data = objOf(data);
    var args = argsOf(ctx);
    var name = strOf(data.name) || strOf(args.name);
    var bytes = numOf(data.bytes);
    if (bytes === null) bytes = strOf(args.content).length;
    var created = data.created === true;

    return ui.card({
      kicker: "SCRIPTS",
      title: created ? t("脚本已保存", "Script saved") : t("脚本已更新", "Script updated"),
      subtitle: name,
      status: ui.pill(created ? "ok" : "info", created ? t("新建", "Created") : t("覆盖", "Overwritten")),
      body: ui.stack(
        ui.metrics([
          { label: t("脚本名", "Name"), value: name },
          { label: t("正文大小", "Size"), value: fmt.bytes(bytes) },
          {
            label: t("动作", "Action"),
            value: created ? t("新建", "Created") : t("同名覆盖", "Overwrote"),
            kind: created ? "ok" : "muted"
          }
        ]),
        /* 正文不回显：保存回执的价值是「哪条脚本、多大、是新是旧」，
           把全文再贴一遍既占地方，也容易让人误以为看的是远端当前内容。 */
        ui.note(
          t("正文没有回显。要核对库里的内容请用 script_get；要执行用 script_run。",
            "The body is not echoed. Use script_get to inspect what is stored, script_run to execute it."),
          "info")
      )
    });
  });

  /* ------------------------------------------------------------------ *
   * script_list —— 脚本库浏览
   * ------------------------------------------------------------------ */

  OneSSH.view("script_list", function (data, ctx) {
    var list = records(objOf(data) && objOf(data).scripts);

    var table = ui.table({
      columns: [
        { label: t("名称", "Name"), key: "name", mono: true },
        {
          label: t("说明", "Description"),
          render: function (row) { return strOf(row.description) || "—"; }
        },
        {
          label: t("大小", "Size"),
          align: "right",
          render: function (row) {
            var bytes = numOf(row.bytes);
            return bytes === null ? "" : fmt.bytes(bytes);
          }
        },
        {
          label: t("更新时间", "Updated"),
          align: "right",
          secondary: true,
          render: function (row) {
            var ts = numOf(row.updated_at);
            return ts === null ? "" : fmt.time(ts);
          }
        }
      ],
      rows: list,
      empty: t("脚本库还是空的，先 script_save 存一条", "No scripts yet — save one with script_save")
    });

    return ui.card({
      kicker: "SCRIPTS",
      title: t("脚本列表", "Scripts"),
      status: list.length
        ? ui.pill("info", fmt.num(list.length) + t(" 个脚本", " scripts"))
        : ui.pill("muted", t("空", "Empty")),
      body: table
    });
  });

  /* ------------------------------------------------------------------ *
   * script_get —— 正文回显
   * ------------------------------------------------------------------ */

  OneSSH.view("script_get", function (data, ctx) {
    var script = objOf(objOf(data) && objOf(data).script) || {};
    var name = strOf(script.name) || strOf(argsOf(ctx).name);
    var content = strOf(script.content);
    var updated = numOf(script.updated_at);

    return ui.card({
      kicker: "SCRIPTS",
      title: name || t("脚本", "Script"),
      subtitle: strOf(script.description),
      chips: updated === null ? [] : [ui.chip(t("更新 ", "updated ") + fmt.time(updated), { mono: true })],
      status: ui.pill("info", fmt.bytes(content.length)),
      body: ui.terminal({
        text: content,
        title: t("脚本正文", "Script body"),
        collapsedLines: SCRIPT_FOLD,
        empty: t("这个脚本是空的", "This script has no body")
      })
    });
  });

  /* ------------------------------------------------------------------ *
   * script_delete —— 删除回执
   * ------------------------------------------------------------------ */

  OneSSH.view("script_delete", function (data, ctx) {
    var deleted = objOf(data) && objOf(data).deleted === true;
    var name = strOf(argsOf(ctx).name);

    return ui.card({
      kicker: "SCRIPTS",
      title: deleted ? t("脚本已删除", "Script deleted") : t("没有删除", "Not deleted"),
      subtitle: name,
      status: deleted ? ui.pill("ok", t("已删除", "Deleted")) : ui.pill("muted", t("未找到", "Not found")),
      body: ui.note(
        deleted
          ? t("删除后无法恢复；需要时只能重新 script_save 保存一份。", "Deletion is permanent — the script must be saved again with script_save.")
          : t("这个名字在脚本库里不存在，确认拼写后再试一次。", "No script with that name — check the spelling and try again."),
        deleted ? "info" : "warn")
    });
  });

  /* ------------------------------------------------------------------ *
   * script_run —— 执行结果，结构与 exec 一致
   * ------------------------------------------------------------------ */

  OneSSH.view("script_run", function (data, ctx) {
    data = objOf(data);
    var args = argsOf(ctx);
    var name = strOf(data.name) || strOf(args.name);
    var code = numOf(data.exit_code);
    var stdout = strOf(data.stdout);
    var stderr = strOf(data.stderr);
    var merged = strOf(data.output);
    var artifact = strOf(data.artifact_id);
    var timedOut = data.timeout === true;
    var truncated = data.truncated === true;

    var metrics = [
      {
        label: t("退出码", "Exit code"),
        // 负数是网关侧哨兵值，不是进程真的返回负数，只能按「没拿到」显示
        value: code === null || code < 0 ? "" : String(code),
        kind: code === 0 ? "ok" : (code === null || code < 0 ? "muted" : "danger")
      },
      {
        label: t("标准错误", "Stderr"),
        value: fmt.bytes(stderr.length),
        kind: stderr.length > 0 ? "warn" : "muted"
      }
    ];
    var totalLines = numOf(data.total_lines);
    if (totalLines !== null) metrics.push({ label: t("输出行数", "Lines"), value: fmt.num(totalLines) });

    var body = [ui.metrics(metrics)];

    if (timedOut) {
      body.push(ui.note(
        t("命令超时后被中断，下面的输出是中断前捕获到的部分。",
          "The command was interrupted after timing out; the output below is what was captured before that."),
        "warn"));
    }
    if (truncated) {
      body.push(ui.note(
        t("输出被截断，完整内容在网关侧 artifact 里，可让 Agent 用 output_read 翻页。",
          "Output was truncated; the full text is kept as an artifact for output_read."),
        "warn"));
    }

    if (stderr) {
      body.push(ui.terminal({
        text: stderr,
        title: t("标准错误", "stderr"),
        variant: "err",
        collapsedLines: 8
      }));
    }
    body.push(ui.terminal({
      text: merged || stdout,
      title: t("标准输出", "stdout"),
      collapsedLines: SCRIPT_FOLD,
      empty: t("脚本没有产生输出", "The script produced no output")
    }));

    var actions = [];
    if (truncated && artifact && ctx.can("output_read")) {
      actions.push(ui.button({
        label: t("查看完整输出", "Full output"),
        icon: "link",
        onClick: function () {
          ctx.navigate("output_read",
            { artifact_id: artifact, offset: 1, limit: 200 },
            t("完整输出", "Full output"));
        }
      }));
    }

    return ui.card({
      kicker: "SCRIPTS",
      title: name || t("执行脚本", "Run script"),
      subtitle: strOf(args.cwd) || "",
      chips: [hostChip(strOf(args.host))],
      status: timedOut
        ? ui.pill("danger", t("超时", "Timed out"))
        : (code === 0 ? ui.pill("ok", t("成功", "Succeeded"))
          : (code === null ? ui.pill("muted", t("状态未知", "Unknown")) : ui.pill("danger", t("失败", "Failed")))),
      actions: actions,
      body: ui.stack(body)
    });
  });
})();
