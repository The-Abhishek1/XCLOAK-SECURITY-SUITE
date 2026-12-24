package services

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"

	"github.com/lib/pq"

	"xcloak-platform/database"
	"xcloak-platform/repositories"
)

// steDesktopPlatforms are the only platform_category values that run the
// desktop agent executor steRealAgentTaskTypes dispatches to
// (xcloak-agent-desktop/agent/executor.go). Mobile (android/ios) agents are
// MDM-managed devices with a completely different command path
// (mdm_commands, polled by the mobile app's CommandService) — they have no
// implementation for any of these task types at all. Before this filter,
// "all agents" targeting queued collect_processes/collect_auth_logs/etc.
// against every mobile agent too; since nothing on the mobile side ever
// looks at agent_tasks, those rows just piled up as permanently
// pending/expired garbage (one test device accumulated 4,500+ leaked rows).
var steDesktopPlatforms = []string{"windows", "linux", "macos"}

// isDesktopCapableAgent reports whether agentID's platform_category is one
// that runs the desktop agent executor. Used to reject dispatching a
// steRealAgentTaskTypes task to an agent that structurally can't run it
// (mobile MDM agents, network/cloud/other categories) — shared by both the
// scheduled-task dispatcher (DispatchSTETask) and the SOAR playbook engine
// (dispatchAgentTask in playbook_engine.go), which independently had the
// same "dispatch to whatever agent triggered/was targeted, regardless of
// platform" gap.
func isDesktopCapableAgent(agentID int) bool {
	// No tenant context is available from the caller (playbook_engine.go
	// passes only alert.AgentID), so the agent's owning tenant is
	// discovered by trying each active tenant's RLS scope in turn.
	tenantIDs, err := repositories.GetActiveTenantIDs()
	if err != nil {
		return false
	}
	var category string
	found := false
	for _, tid := range tenantIDs {
		werr := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			return tx.QueryRow(`SELECT platform_category FROM agents WHERE id=$1`, agentID).Scan(&category)
		})
		if werr == nil {
			found = true
			break
		}
	}
	if !found {
		return false
	}
	for _, p := range steDesktopPlatforms {
		if category == p {
			return true
		}
	}
	return false
}

// SyncSTEExecutions reflects the real status of every agent_tasks row a
// still-"running" execution is waiting on. An execution only turns
// "completed" once ALL of its dispatched tasks genuinely completed; it
// turns "failed" as soon as any of them fails or expires. Never fabricates
// completion via a timer. Exported (moved from api/scheduled_tasks_enterprise.go)
// so both the read-triggered call from GetSTEExecutions and the periodic
// background sweep below share one implementation.
func SyncSTEExecutions(tid int, ids []int) {
	if len(ids) == 0 {
		return
	}
	type pending struct {
		id                      int
		taskID, taskName, links string
	}
	err := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
		rows, err := tx.Query(`SELECT id,task_id,task_name,COALESCE(agent_task_ids,'[]')
			FROM ste_executions WHERE tenant_id=$1 AND status='running' AND id=ANY($2) ORDER BY id`, tid, pq.Array(ids))
		if err != nil {
			return err
		}
		list := []pending{}
		for rows.Next() {
			var p pending
			if err := rows.Scan(&p.id, &p.taskID, &p.taskName, &p.links); err != nil {
				rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
				return err
			}
			list = append(list, p)
		}
		rows.Close() // #nosec G104 -- error is intentionally ignored at this call site
		if err := rows.Err(); err != nil {
			return err
		}
		for _, p := range list {
			var linked []int
			reason := ""
			if json.Unmarshal([]byte(p.links), &linked) != nil || len(linked) == 0 {
				reason = "Execution has no tracked agent tasks"
			}
			successes, failures, open := 0, 0, 0
			if len(linked) > 0 {
				err := tx.QueryRow(`SELECT count(*) FILTER (WHERE status='completed'),
					count(*) FILTER (WHERE status IN ('failed','expired','rejected','cancelled')),
					count(*) FILTER (WHERE status NOT IN ('completed','failed','expired','rejected','cancelled'))
					FROM agent_tasks WHERE tenant_id=$1 AND id=ANY($2)`, tid, pq.Array(linked)).Scan(&successes, &failures, &open)
				if err != nil {
					return err
				}
			}
			if open > 0 {
				continue
			}
			if missing := len(linked) - successes - failures; missing > 0 {
				reason = "One or more tracked agent tasks are missing"
				failures += missing
			} else if failures > 0 {
				reason = "One or more agent tasks failed, expired, or were cancelled"
			}
			status, code, severity := "completed", 0, "info"
			if reason != "" {
				status, code, severity = "failed", 1, "warning"
			}
			updated, err := tx.Exec(`UPDATE ste_executions SET status=$1,end_time=now() AT TIME ZONE 'UTC',
				duration=GREATEST(0,LEAST(2147483647,EXTRACT(EPOCH FROM ((now() AT TIME ZONE 'UTC') - start_time))*1000))::integer,
				exit_code=$2,success_count=$3,failure_count=$4,error_message=NULLIF($5,'')
				WHERE tenant_id=$6 AND id=$7 AND status='running'`,
				status, code, successes, failures, reason, tid, p.id)
			if err != nil {
				return err
			}
			if count, err := updated.RowsAffected(); err != nil || count == 0 {
				if err != nil {
					return err
				}
				continue
			}
			if _, err := tx.Exec(`UPDATE ste_tasks SET success_count=COALESCE(success_count,0)+($3='completed')::int,
				failure_count=COALESCE(failure_count,0)+($3='failed')::int WHERE tenant_id=$1 AND task_id=$2`,
				tid, p.taskID, status); err != nil {
				return err
			}
			if err := writeSTENotification(tx, tid, p.taskID, p.taskName, "task_"+status, fmt.Sprintf("%s %s", p.taskName, status), severity); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		slog.Warn("Could not reconcile scheduled executions", "tenant_id", tid, "error", err)
	}
}

// SyncAllRunningSTEExecutions is the scheduler-tick variant of
// SyncSTEExecutions — it doesn't require a caller to already know which
// tenant/ids to check, so a dispatched task's completion gets reflected
// even when nobody is actively viewing the Execution History tab. Before
// this existed, syncSTEExecutions (its api-package predecessor) had zero
// callers anywhere in the codebase — every "running" execution stayed
// "running" forever regardless of real agent completion.
func SyncAllRunningSTEExecutions() {
	tenantIDs, err := repositories.GetActiveTenantIDs()
	if err != nil {
		return
	}
	for _, tid := range tenantIDs {
		ids := []int{}
		werr := database.WithTenantTx(context.Background(), tid, func(tx *sql.Tx) error {
			idRows, err := tx.Query(`SELECT id FROM ste_executions WHERE tenant_id=$1 AND status='running'`, tid)
			if err != nil {
				return err
			}
			defer idRows.Close()
			for idRows.Next() {
				var id int
				if idRows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			return nil
		})
		if werr != nil {
			continue
		}
		SyncSTEExecutions(tid, ids)
	}
}
