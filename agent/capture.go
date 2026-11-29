package agent

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sidequestion"
)

// captureRun drives one agent turn-to-completion over Session.Prompt and emits a
// coalesced ActivityRecord per execution step (tool_use / tool_result / text /
// thinking / result). It is shared by every LLM agent in the system (worker,
// planner, …) so their execution is visible instead of a black box — the old
// agentcore.Run discarded every event. The emitted records carry only
// Kind/Tool/ToolUseID/IsError/Summary/Detail; the caller's emit fills in
// IntentID/Worker. Returns the terminal error.
//
// KindText/KindThinking arrive as streaming deltas (one event per fragment); a
// contiguous run is coalesced into a single record so the trace shows whole
// messages, not dozens of fragments.
func captureRun(ctx context.Context, opts agentcore.Options, input string, emit func(db.Activity)) error {
	s := agentcore.NewSession(opts)
	defer closeAfterUse(s) // release the session's background-task manager (temp dir + processes)
	_, _, err := captureRunSession(ctx, s, input, emit)
	return err
}

// captureRunSession is captureRun over an existing session, so a caller can run
// multiple prompts on the SAME conversation (e.g. a settlement round that reuses
// the worker's accumulated context after the main run hit max_turns).
func captureRunSession(ctx context.Context, s *agentcore.Session, input string, emit func(db.Activity)) (string, harness.TerminalReason, error) {
	ctx, cancelPoll := context.WithCancelCause(ctx)
	defer cancelPoll(nil)
	pollDet := newPollLoopDetector()
	gateHooks, _ := gateConstantHooksFromContext(ctx)
	gateDet := newGateConstantDetector(gateHooks)
	ctx, auditTrace := intercept.WithTrace(ctx, input, approvalHistory(s.Messages()))
	defer auditTrace.Finish()
	// Observe each model call's stop reason, so a provider refusal is reported as
	// one (terminalText) and is not answered with an idle-turn rerun (steerHooks).
	ctx = WithStopTracker(ctx)
	log := sessionActivityLog{
		emit: emit, trace: auditTrace, toolNames: map[string]string{},
		lastTool: runTrace{startedAt: time.Now()}, poll: pollDet, gate: gateDet,
	}
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			log.flushText()
			return log.finalText, log.reason, log.recordPromptError(ctx, err)
		}
		switch ev.Kind {
		case harness.KindToolUse:
			log.recordToolUse(ctx, ev.ToolUse)
		case harness.KindToolResult:
			if stopErr := log.recordToolResult(ctx, ev.ToolResult); stopErr != nil {
				cancelPoll(stopErr)
				return log.finalText, log.reason, stopErr
			}
		case harness.KindText:
			log.addText("text", ev.Text)
		case harness.KindThinking:
			log.addText("thinking", ev.Text)
		case harness.KindUsage:
			log.recordUsage(ev.Usage)
		case harness.KindResult:
			log.recordTerminal(ctx, ev.Terminal)
		case harness.KindProgress:
			// Progress notifications have no activity record.
		}
	}
	log.flushText() // safety: any unflushed text if the stream ended without KindResult
	return log.finalText, log.reason, log.err
}

type sessionActivityLog struct {
	emit         func(db.Activity)
	trace        *intercept.Trace
	toolNames    map[string]string
	lastTool     runTrace
	poll         *pollLoopDetector
	gate         *gateConstantDetector
	bufferedKind string
	bufferedText strings.Builder
	lastUsage    *llm.Usage
	finalText    string
	reason       harness.TerminalReason
	err          error
}

func (l *sessionActivityLog) recordUsage(usage *llm.Usage) {
	// Keep buffered text until the terminal event can deduplicate it.
	if usage == nil {
		return
	}
	u := *usage
	l.lastUsage = &u
	l.record(db.Activity{Kind: "usage",
		InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
		CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens})
}

func (l *sessionActivityLog) recordTerminal(ctx context.Context, term *harness.Terminal) {
	if term == nil {
		return
	}
	if term.Reason != harness.ReasonAbortedStreaming {
		sidequestion.Finish(ctx, term.Messages)
	}
	l.finalText = term.Text
	l.reason = term.Reason
	l.flushTerminal(term.Text)
	l.record(terminalActivity(ctx, term, &l.lastTool))
	if term.Err != nil {
		l.err = term.Err
	}
}

func (l *sessionActivityLog) record(r db.Activity) {
	if r.Kind == "text" || r.Kind == "tool_result" {
		l.trace.Append(db.InterceptContextEntry{Kind: r.Kind, Tool: r.Tool, ToolUseID: r.ToolUseID, Text: r.Detail, IsError: r.IsError})
	}
	if l.emit != nil {
		l.emit(r)
	}
}

func (l *sessionActivityLog) recordToolUse(ctx context.Context, use *llm.ContentBlock) {
	if use == nil {
		return
	}
	intercept.TouchStatefulHeartbeat(ctx)
	l.flushText()
	l.toolNames[use.ID] = use.Name
	in := string(use.Input)
	l.lastTool.start(use.ID, use.Name, in)
	l.trace.Start(use.ID, use.Name, use.Input)
	l.poll.onToolUse(use.ID, use.Name, in)
	l.gate.onToolUse(use.ID, use.Name, in)
	l.record(db.Activity{Kind: "tool_use", Tool: use.Name, ToolUseID: use.ID,
		Summary: use.Name + " " + firstLine(in, 200), Detail: in})
}

func (l *sessionActivityLog) recordToolResult(ctx context.Context, result *llm.ContentBlock) error {
	if result == nil {
		return nil
	}
	intercept.TouchStatefulHeartbeat(ctx)
	l.flushText()
	out := blocksText(result.Content)
	l.lastTool.done(result.ToolUseID)
	l.trace.Complete(result.ToolUseID, out, result.IsError)
	l.record(db.Activity{Kind: "tool_result", Tool: l.toolNames[result.ToolUseID], ToolUseID: result.ToolUseID,
		IsError: result.IsError, Summary: firstLine(out, 200), Detail: out})
	gRecs, sweepDetected := l.gate.onToolResultMulti(result.ToolUseID, out, result.IsError)
	recordGateActivities(l.gate.hooks, gRecs, l.record)
	if sweepDetected {
		return ErrSweepLoopDetected
	}
	if l.poll.onToolResult(result.ToolUseID, out, result.IsError) {
		return ErrPollLoopDetected
	}
	return nil
}

func (l *sessionActivityLog) recordPromptError(ctx context.Context, err error) error {
	if ctx.Err() != nil { // engine/user cancellation, not a provider failure
		sum, detail := terminalText(ctx, &harness.Terminal{Reason: l.reason, Err: ctx.Err()}, &l.lastTool)
		l.record(activityWithUsage(db.Activity{Kind: "result", IsError: false, Summary: firstLine(sum, 400), Detail: detail}, l.lastUsage))
		return ctx.Err()
	}
	l.record(activityWithUsage(db.Activity{Kind: "result", IsError: true, Summary: "execution error: " + err.Error(), Detail: err.Error()}, l.lastUsage))
	return err
}

func recordGateActivities(hooks GateConstantHooks, records []GateConstantRecord, rec func(db.Activity)) {
	if hooks.RecordGateConstant == nil {
		return
	}
	for _, gRec := range records {
		fid, err := hooks.RecordGateConstant(gRec)
		if err != nil || fid <= 0 {
			continue
		}
		rec(db.Activity{
			Kind:    "text",
			Summary: fmt.Sprintf("Recorded gate_constant fact #%d on %s%s (HTTP %d across %d probes)", fid, gRec.Host, gRec.Path, gRec.Status, gRec.SampleCount),
		})
	}
}

func (l *sessionActivityLog) flushText() {
	if l.bufferedText.Len() == 0 {
		return
	}
	s := strings.TrimSpace(l.bufferedText.String())
	k := l.bufferedKind
	l.bufferedText.Reset()
	l.bufferedKind = ""
	if s != "" {
		l.record(db.Activity{Kind: k, Summary: firstLine(s, 200), Detail: s})
	}
}

func (l *sessionActivityLog) addText(kind, text string) {
	if text == "" {
		return
	}
	if l.bufferedKind != "" && l.bufferedKind != kind {
		l.flushText()
	}
	l.bufferedKind = kind
	l.bufferedText.WriteString(text)
}

func (l *sessionActivityLog) flushTerminal(finalText string) {
	// the buffered tail text usually equals Terminal.Text (final answer);
	// drop it to avoid a duplicate record, the result row carries it.
	if l.bufferedKind == "text" && strings.TrimSpace(l.bufferedText.String()) == strings.TrimSpace(finalText) {
		l.bufferedText.Reset()
		l.bufferedKind = ""
	}
	l.flushText() // flush any trailing thinking / non-final text
}

func terminalActivity(ctx context.Context, term *harness.Terminal, lastTool *runTrace) db.Activity {
	sum, detail := term.Text, term.Text
	if sum == "" || term.Reason == harness.ReasonAbortedTools || term.Reason == harness.ReasonAbortedStreaming {
		sum, detail = terminalText(ctx, term, lastTool)
	}
	u := term.Usage // cumulative token usage for this session
	code, _, _, hasAbort := AbortReason(ctx)
	isErr := term.Err != nil && (!hasAbort || code != "operator_handoff")
	return db.Activity{Kind: "result", IsError: isErr,
		Summary: firstLine(sum, 400), Detail: detail,
		InputTokens: &u.InputTokens, OutputTokens: &u.OutputTokens,
		CacheReadTokens: &u.CacheReadTokens, CacheWriteTokens: &u.CacheWriteTokens}
}

func activityWithUsage(activity db.Activity, usage *llm.Usage) db.Activity {
	if usage == nil {
		return activity
	}
	u := *usage
	activity.InputTokens = &u.InputTokens
	activity.OutputTokens = &u.OutputTokens
	activity.CacheReadTokens = &u.CacheReadTokens
	activity.CacheWriteTokens = &u.CacheWriteTokens
	return activity
}

// blocksText concatenates the text of a tool-result's content blocks.
func blocksText(blocks []llm.ContentBlock) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

// firstLine returns a single-line, rune-capped preview for the summary column.
func firstLine(s string, limit int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > limit {
		s = string([]rune(s)[:limit]) + "…"
	}
	return s
}

// Preserve the recorded session's visible messages, excluding thinking blocks.
// This is audit context; the judge receives only bounded, paired execution
// evidence selected from it, never assistant prose or thinking blocks.
func approvalHistory(messages []llm.Message) []db.InterceptContextEntry {
	var entries []db.InterceptContextEntry
	for _, message := range messages {
		for _, block := range message.Content {
			entry := db.InterceptContextEntry{Kind: string(message.Role)}
			switch block.Type {
			case llm.BlockText:
				entry.Text = block.Text
			case llm.BlockToolUse:
				entry.Kind, entry.Tool, entry.ToolUseID, entry.Text = "tool_use", block.Name, block.ID, string(block.Input)
			case llm.BlockToolResult:
				entry.Kind, entry.ToolUseID, entry.Text, entry.IsError = "tool_result", block.ToolUseID, blocksText(block.Content), block.IsError
			case llm.BlockCompactBoundary, llm.BlockThinking, llm.BlockRedactedThinking:
				continue
			default:
				continue
			}
			entries = append(entries, entry)
		}
	}
	return entries
}
