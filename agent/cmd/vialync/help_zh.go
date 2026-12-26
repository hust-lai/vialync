// help_zh.go localizes Cobra's built-in help/usage rendering into Chinese.
//
// Cobra hard-codes English section headers ("Usage:", "Flags:", "Available Commands:", the trailing
// "Use \"...\" for more information" hint) and English descriptions for the auto-added `help` and
// `completion` commands. Those are the most visible text when a user runs `vialync`, `vialync --help`,
// or `vialync <cmd> --help`, so they are overridden here once on the root command. Cobra propagates the
// usage template from the root to every subcommand automatically.
//
// This is deliberately not an i18n framework: the tool ships Chinese only, so the strings are written
// inline. If an English build is ever needed, this file plus the per-command Short/Long strings are the
// only places to touch.

package main

import (
	"regexp"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// defaultAnnoRe matches pflag's hard-coded English "(default ...)" annotation, which pflag appends itself in
// FlagUsages and offers no hook to override. It is rewritten to Chinese by flagUsagesZh below.
var defaultAnnoRe = regexp.MustCompile(`\(default ([^)]*)\)`)

// flagUsagesZh renders a flag set's usage block, translating pflag's English "(default ...)" annotation so the
// flag listings carry no stray English. It is wired into usageTemplateZh via cobra.AddTemplateFunc.
func flagUsagesZh(f *pflag.FlagSet) string {
	return defaultAnnoRe.ReplaceAllString(f.FlagUsages(), "（默认 $1）")
}

// cobraErrRules maps Cobra/pflag's hard-coded English validation errors to Chinese. Cobra builds these
// messages internally (ExactArgs/MinimumNArgs/NoArgs, flag parsing) and exposes no localization hook, so the
// only place to translate them is the reporting boundary — guardedExecute prints whatever Execute returns.
var cobraErrRules = []struct {
	re   *regexp.Regexp
	repl string
}{
	{regexp.MustCompile(`^unknown flag: (.*)$`), "未知选项：$1"},
	{regexp.MustCompile(`^unknown shorthand flag: '(\w)' in (.*)$`), "未知短选项：$2"},
	{regexp.MustCompile(`^flag needs an argument: (.*)$`), "选项缺少参数：$1"},
	{regexp.MustCompile(`^invalid argument "([^"]*)" for "([^"]*)" flag: (.*)$`), "选项 $2 的值 \"$1\" 无效：$3"},
	{regexp.MustCompile(`^accepts at most (\d+) arg\(s\), received (\d+)$`), "最多接受 $1 个参数，实际收到 $2 个"},
	{regexp.MustCompile(`^accepts between (\d+) and (\d+) arg\(s\), received (\d+)$`), "参数个数需在 $1 到 $2 之间，实际收到 $3 个"},
	{regexp.MustCompile(`^accepts (\d+) arg\(s\), received (\d+)$`), "需要 $1 个参数，实际收到 $2 个"},
	{regexp.MustCompile(`^requires at least (\d+) arg\(s\), only received (\d+)$`), "至少需要 $1 个参数，实际只收到 $2 个"},
	{regexp.MustCompile(`^unknown command "([^"]*)" for "([^"]*)"$`), "未知子命令 \"$1\"（属于 \"$2\"）"},
}

// localizeCobraError translates a Cobra/pflag validation error into Chinese, falling back to the original
// text when nothing matches (a real runtime error from a command's Run is already Chinese).
func localizeCobraError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	for _, r := range cobraErrRules {
		if r.re.MatchString(s) {
			return r.re.ReplaceAllString(s, r.repl)
		}
	}
	return s
}

// usageTemplateZh mirrors Cobra's default usage template with the section headers translated. The command
// groups feature is not used by this CLI, so the group branches of the default template are omitted.
const usageTemplateZh = `用法:{{if .Runnable}}
  {{.UseLine}}{{end}}{{if .HasAvailableSubCommands}}
  {{.CommandPath}} [命令]{{end}}{{if gt (len .Aliases) 0}}

别名:
  {{.NameAndAliases}}{{end}}{{if .HasExample}}

示例:
{{.Example}}{{end}}{{if .HasAvailableSubCommands}}

可用命令:{{range .Commands}}{{if (or .IsAvailableCommand (eq .Name "help"))}}
  {{rpad .Name .NamePadding }} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableLocalFlags}}

选项:
{{flagUsagesZh .LocalFlags | trimTrailingWhitespaces}}{{end}}{{if .HasAvailableInheritedFlags}}

全局选项:
{{flagUsagesZh .InheritedFlags | trimTrailingWhitespaces}}{{end}}{{if .HasHelpSubCommands}}

附加帮助主题:{{range .Commands}}{{if .IsAdditionalHelpTopicCommand}}
  {{rpad .CommandPath .CommandPathPadding}} {{.Short}}{{end}}{{end}}{{end}}{{if .HasAvailableSubCommands}}

使用 "{{.CommandPath}} [命令] --help" 查看更多命令的帮助。{{end}}
`

// applyChineseHelp switches the root command (and, through inheritance, every subcommand) to the Chinese
// usage template and gives the auto-added `help` / `completion` commands Chinese descriptions. It also
// suppresses Cobra's own "Error: ..." printing so the error line is emitted once, in Chinese, by
// guardedExecute (see diagreport.go).
func applyChineseHelp(root *cobra.Command) {
	// Register the Chinese flag-usage renderer used by usageTemplateZh (see flagUsagesZh).
	cobra.AddTemplateFunc("flagUsagesZh", flagUsagesZh)

	root.SetUsageTemplate(usageTemplateZh)

	// Materialize the default help/completion commands so their text can be localized before Execute runs.
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	for _, c := range root.Commands() {
		switch c.Name() {
		case "help":
			c.Short = "查看任意命令的帮助"
			c.Long = "查看任意命令的帮助，例如 `vialync help ssh`。"
		case "completion":
			c.Short = "生成指定 shell 的自动补全脚本"
			c.Long = "生成 vialync 在指定 shell 下的自动补全脚本。"
			for _, sub := range c.Commands() {
				sub.Short = "为 " + sub.Name() + " 生成自动补全脚本"
			}
		}
	}

	// Cobra adds a "-h, --help" flag to every command whose usage it hard-codes as "help for <name>".
	// Materialize and localize it across the whole tree; otherwise every command's help output would
	// still show one English line among the Chinese ones.
	var localizeHelpFlag func(c *cobra.Command)
	localizeHelpFlag = func(c *cobra.Command) {
		c.InitDefaultHelpFlag()
		if f := c.Flags().Lookup("help"); f != nil {
			f.Usage = "显示帮助信息"
		}
		for _, sub := range c.Commands() {
			localizeHelpFlag(sub)
		}
	}
	localizeHelpFlag(root)

	// Let guardedExecute print the single, Chinese-prefixed error line instead of Cobra's "Error: ...".
	root.SilenceErrors = true
}
