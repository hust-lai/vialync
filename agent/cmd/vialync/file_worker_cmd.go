// file_worker_cmd.go `vialync file-worker` user-context read worker (hidden).
//
// The core agent may run as SYSTEM (Windows service) or root (Linux systemd). To keep the privileged service
// from reading any user's folders, browse/download operations are proxied to this worker, which runs in the
// logged-in user's own context and opens the authorized roots under that user's OS permissions.
//
// It is started automatically by the tray companion (`ensureFileWorkerRunning`) and normally never run by hand.

package main

import (
	"github.com/spf13/cobra"

	"github.com/hust-lai/vialync/agent/internal/agent"
)

// newFileWorkerCmd returns the hidden user-context file worker subcommand.
func newFileWorkerCmd() *cobra.Command {
	return &cobra.Command{
		Use:    "file-worker",
		Short:  "用户上下文的文件读取 worker（内部使用）",
		Hidden: true,
		Run: func(cmd *cobra.Command, args []string) {
			agent.RunFileWorker()
		},
	}
}
