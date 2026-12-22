package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"os"
	"strconv"
	"sync"
	"time"

	"xcloak-agent-desktop/agent"
	"xcloak-agent-desktop/config"
	"xcloak-agent-desktop/models"

	"golang.org/x/term"
)

const (
	heartbeatInterval  = 30 * time.Second
	pollInterval       = 15 * time.Second
	registerMaxRetry   = 10
	registerRetryWait  = 5 * time.Second
	maxConcurrentTasks = 4
)

// Version is set at build time via -ldflags "-X main.Version=1.2.3"
var Version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "replace-token" {
		if err := replaceToken(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	agent.InitLogger()

	agent.CurrentVersion = Version

	rand.Seed(time.Now().UnixNano()) //nolint:staticcheck

	var agentID int

	if existingToken := agent.LoadToken(); existingToken != "" {
		for attempt := 1; attempt <= registerMaxRetry; attempt++ {
			id, err := agent.ResumeSession()
			if err == nil {
				agentID = id
				slog.Info("resumed session", "agent_id", agentID)
				goto startLoops
			}
			if errors.Is(err, agent.ErrSavedTokenRejected) {
				slog.Warn("saved token rejected — re-registering", "err", err)
				break
			}
			slog.Warn("unable to resume agent session", "attempt", attempt, "err", err)
			if attempt == registerMaxRetry {
				os.Exit(1)
			}
			time.Sleep(registerRetryWait)
		}
	}

	for attempt := 1; attempt <= registerMaxRetry; attempt++ {
		id, err := agent.Register()
		if err == nil {
			agentID = id
			break
		}
		if errors.Is(err, agent.ErrInvalidToken) {
			// Token missing or rejected — prompt user interactively (3 attempts)
			id, err = agent.RegisterInteractive(3)
			if err == nil {
				agentID = id
				break
			}
			slog.Error("registration failed", "err", err)
			os.Exit(1)
		}
		// Network / server error — retry with delay
		slog.Warn("registration attempt failed", "attempt", attempt, "max", registerMaxRetry, "err", err)
		if attempt == registerMaxRetry {
			slog.Error("all registration attempts failed — exiting")
			slog.Info("fix: check SERVER_URL and ensure the XCloak backend is reachable")
			os.Exit(1)
		}
		time.Sleep(registerRetryWait)
	}

startLoops:
	slog.Info("agent running", "agent_id", agentID, "version", Version)

	go func() {
		for {
			agent.SendHeartbeat(agentID)
			time.Sleep(heartbeatInterval)
		}
	}()

	agent.StartCollectors(agentID)
	agent.StartDesktopPolicyMonitor()
	agent.StartFirewallStatsCollector()
	if config.MonitorOnly() {
		slog.Info("monitor-only mode: remote tasks and self-updates disabled")
		select {}
	}
	agent.StartSelfUpdateChecker()

	taskSem := make(chan struct{}, maxConcurrentTasks)
	var inFlightMu sync.Mutex
	inFlight := make(map[int]struct{})

	consecutiveErrors := 0

	for {
		tasks, err := agent.FetchTasks(agentID)
		if err != nil {
			consecutiveErrors++
			backoff := time.Duration(consecutiveErrors) * 5 * time.Second
			if backoff > 2*time.Minute {
				backoff = 2 * time.Minute
			}
			slog.Warn("task poll error", "consecutive", consecutiveErrors, "err", err, "backoff", backoff)
			time.Sleep(backoff)
			continue
		}
		consecutiveErrors = 0
		for _, task := range tasks {
			inFlightMu.Lock()
			if _, running := inFlight[task.ID]; running {
				inFlightMu.Unlock()
				continue
			}
			inFlight[task.ID] = struct{}{}
			inFlightMu.Unlock()

			select {
			case taskSem <- struct{}{}:
				go func(t models.AgentTask) {
					defer func() {
						<-taskSem
						inFlightMu.Lock()
						delete(inFlight, t.ID)
						inFlightMu.Unlock()
					}()
					agent.ExecuteTask(t)
				}(task)
			default:
				// Concurrency cap reached; release dedup entry so the next poll picks it up.
				inFlightMu.Lock()
				delete(inFlight, task.ID)
				inFlightMu.Unlock()
				slog.Warn("task concurrency limit reached — deferring task", "task_id", task.ID, "limit", maxConcurrentTasks)
			}
		}
		time.Sleep(pollInterval)
	}
}

// replaceToken reads the credential from a terminal or standard input so it
// does not appear in the command arguments or shell history.
func replaceToken(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: xcloak-agent-desktop replace-token AGENT_ID")
	}
	id, err := strconv.Atoi(args[0])
	if err != nil || id <= 0 {
		return fmt.Errorf("enter a valid agent ID")
	}
	var token []byte
	if term.IsTerminal(int(os.Stdin.Fd())) {
		fmt.Fprint(os.Stderr, "Replacement token: ")
		token, err = term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
	} else {
		token, err = io.ReadAll(io.LimitReader(os.Stdin, 256))
	}
	if err != nil {
		return fmt.Errorf("read replacement token: %w", err)
	}
	if err := agent.ReplaceToken(string(token), id); err != nil {
		return err
	}
	fmt.Printf("Saved the replacement token for agent #%d. Restart the agent service.\n", id)
	return nil
}
