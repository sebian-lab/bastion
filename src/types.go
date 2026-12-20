package main

type Finding struct {
	Engine       string `json:"engine"`
	RuleID       string `json:"rule_id"`
	Severity     string `json:"severity"` // CRITICAL, HIGH, MEDIUM, LOW, INFO
	Category     string `json:"category"` // SECURITY, VULNERABILITY, SECRET, BUG, PERFORMANCE, BEST_PRACTICE, DAST
	File         string `json:"file"`
	Line         int    `json:"line"`
	Column       int    `json:"column"`
	Message      string `json:"message"`
	Suggestion   string `json:"suggestion,omitempty"`
	CWE          string `json:"cwe,omitempty"`
	Reachability string `json:"reachability,omitempty"` // REACHABLE, LIKELY_UNUSED, DEV_ONLY
	Dataflow     string `json:"dataflow,omitempty"`     // Cross-file source -> sink trace (CodeQL)
	Fingerprint  string `json:"fingerprint,omitempty"`
}

type EngineStatus struct {
	Name       string `json:"name"`
	Repo       string `json:"repo"`
	Status     string `json:"status"` // ok, skipped, error
	Findings   int    `json:"findings"`
	DurationMs int64  `json:"duration_ms"`
	Note       string `json:"note,omitempty"`
}

type StackInfo struct {
	TotalFiles int            `json:"total_files"`
	Languages  map[string]int `json:"languages"`
	Frameworks []string       `json:"frameworks"`
	HasJS      bool           `json:"-"`
	HasCSS     bool           `json:"-"`
	HasJSON    bool           `json:"-"`
	HasPython  bool           `json:"-"`
	HasJava    bool           `json:"-"`
	HasCCpp    bool           `json:"-"`
	HasRust    bool           `json:"-"`
	HasGo      bool           `json:"-"`
	HasHTML    bool           `json:"-"`
	HasDepsIaC bool           `json:"-"`
}

type HealthMetrics struct {
	LinesOfCode      int     `json:"lines_of_code"`
	TotalLines       int     `json:"total_lines"`
	Complexity       int     `json:"complexity"`
	DuplicationPct   float64 `json:"duplication_pct"`
	DuplicatedLines  int     `json:"duplicated_lines"`
	DuplicatedBlocks int     `json:"duplicated_blocks"`
}

type HistoryEntry struct {
	Timestamp      string         `json:"timestamp"`
	Commit         string         `json:"commit"`
	Branch         string         `json:"branch"`
	Score          int            `json:"score"`
	Grade          string         `json:"grade"`
	TotalFindings  int            `json:"total_findings"`
	BySeverity     map[string]int `json:"by_severity"`
	DuplicationPct float64        `json:"duplication_pct"`
	Fingerprints   []string       `json:"fingerprints,omitempty"`
}

type Summary struct {
	Score         int            `json:"score"`
	Grade         string         `json:"grade"`
	TotalFindings int            `json:"total_findings"`
	Deduplicated  int            `json:"deduplicated"`
	NewOnly       bool           `json:"new_only,omitempty"`
	BySeverity    map[string]int `json:"by_severity"`
	ByCategory    map[string]int `json:"by_category"`
	ByEngine      map[string]int `json:"by_engine"`
}

type AgentIssue struct {
	Severity   string `json:"severity"`
	Category   string `json:"category"`
	File       string `json:"file"`
	Engine     string `json:"engine"`
	RuleID     string `json:"rule_id"`
	Count      int    `json:"count"`
	Lines      []int  `json:"lines,omitempty"`
	Message    string `json:"message"`
	Suggestion string `json:"suggestion,omitempty"`
	CWE        string `json:"cwe,omitempty"`
	Dataflow   string `json:"dataflow,omitempty"`
}

type AgentSummary struct {
	AutoFixable int          `json:"auto_fixable"`
	NextSteps   []string     `json:"next_steps,omitempty"`
	Issues      []AgentIssue `json:"issues,omitempty"`
}

type Report struct {
	Tool       string         `json:"tool"`
	Version    string         `json:"version"`
	Target     string         `json:"target"`
	Mode       string         `json:"mode"`
	Timestamp  string         `json:"timestamp"`
	DurationMs int64          `json:"duration_ms"`
	Stack      StackInfo      `json:"stack"`
	Health     HealthMetrics  `json:"health"`
	Summary    Summary        `json:"summary"`
	Engines    []EngineStatus `json:"engines"`
	Findings   []Finding      `json:"findings"`
	Agent      *AgentSummary  `json:"agent,omitempty"`
	History    []HistoryEntry `json:"history,omitempty"`
}
