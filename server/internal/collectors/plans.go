package collectors

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"db-vitals/server/internal/security"
)

const MaxXMLDepth = 64

// PlanInsight describes a static diagnostic finding extracted from a query plan.
type PlanInsight struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Operator string `json:"operator,omitempty"`
	Message  string `json:"message"`
}

// PlanDiff summarizes structural and cost differences between two captured query plans.
type PlanDiff struct {
	CostA            float64  `json:"cost_a"`
	CostB            float64  `json:"cost_b"`
	CostDeltaPct     float64  `json:"cost_delta_pct"`
	AddedOperators   []string `json:"added_operators"`
	RemovedOperators []string `json:"removed_operators"`
	AddedWarnings    []string `json:"added_warnings"`
	RemovedWarnings  []string `json:"removed_warnings"`
}

// PlanNode is a safe parsed AST representation for both SQL Server Showplan XML and PG EXPLAIN JSON.
type PlanNode struct {
	Operator   string     `json:"operator"`
	Object     string     `json:"object,omitempty"`
	CostPct    float64    `json:"cost_pct,omitempty"`
	EstRows    float64    `json:"est_rows,omitempty"`
	ActualRows float64    `json:"actual_rows,omitempty"`
	Warnings   []string   `json:"warnings,omitempty"`
	Children   []PlanNode `json:"children,omitempty"`
}

// DeadlockGraph is a safe parsed representation of an XML deadlock report.
type DeadlockGraph struct {
	Processes []DeadlockProcess  `json:"processes"`
	Resources []DeadlockResource `json:"resources"`
}

type DeadlockProcess struct {
	ID       string `json:"id"`
	SPID     string `json:"spid"`
	Status   string `json:"status"`
	WaitTime string `json:"wait_time"`
	IsVictim bool   `json:"is_victim"`
	InputBuf string `json:"input_buf"`
}

type DeadlockResource struct {
	Kind       string `json:"kind"`
	ObjectName string `json:"object_name"`
	Mode       string `json:"mode"`
}

// ParseShowplanXML parses SQL Server Showplan XML enforcing max depth 64 and rejecting DTD/ENTITY (XXE defense).
func ParseShowplanXML(raw string) (*PlanNode, []security.CompiledParam, error) {
	if len(raw) > 2*1024*1024 {
		return nil, nil, errors.New("plan XML exceeds 2 MB limit")
	}
	dec := xml.NewDecoder(bytes.NewBufferString(raw))
	dec.Strict = true
	dec.Entity = map[string]string{}

	depth := 0
	var stack []*PlanNode
	var root *PlanNode
	var pendingWarnings []string
	var params []security.CompiledParam
	inParamList := false

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, nil, errors.New("XML DTD/directive rejected (XXE defense)")
		case xml.StartElement:
			depth++
			if depth > MaxXMLDepth {
				return nil, nil, fmt.Errorf("XML nesting depth exceeds limit %d", MaxXMLDepth)
			}
			local := t.Name.Local
			if local == "ParameterList" {
				inParamList = true
			}
			if inParamList && local == "ColumnReference" {
				var cp security.CompiledParam
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "Column":
						cp.Name = a.Value
					case "ParameterDataType":
						cp.Type = a.Value
					case "ParameterCompiledValue":
						cp.Value = a.Value
					}
				}
				if cp.Name != "" {
					params = append(params, cp)
				}
			}
			if local == "RelOp" {
				node := &PlanNode{}
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "PhysicalOp":
						node.Operator = a.Value
					case "EstimatedTotalSubtreeCost":
						_, _ = fmt.Sscanf(a.Value, "%f", &node.CostPct)
					case "EstimateRows":
						_, _ = fmt.Sscanf(a.Value, "%f", &node.EstRows)
					}
				}
				if strings.Contains(strings.ToLower(node.Operator), "key lookup") {
					node.Warnings = append(node.Warnings, "key_lookup")
				}
				if len(stack) == 0 {
					for _, pw := range pendingWarnings {
						node.Warnings = appendUniqueStr(node.Warnings, pw)
					}
					pendingWarnings = nil
					root = node
				} else {
					parent := stack[len(stack)-1]
					parent.Children = append(parent.Children, *node)
					// Point to appended copy for nested children.
					node = &parent.Children[len(parent.Children)-1]
				}
				stack = append(stack, node)
			}
			// Capture static Showplan warnings on active RelOp (or root if outside RelOp).
			var warnCode string
			switch local {
			case "PlanAffectingConvert":
				warnCode = "implicit_conversion"
			case "SpillToTempDb", "SortSpillDetails", "HashSpillDetails":
				warnCode = "tempdb_spill"
			case "MemoryGrantWarning":
				warnCode = "excessive_memory_grant"
			case "MissingIndexes":
				warnCode = "missing_index"
			case "NoJoinPredicate":
				warnCode = "no_join_predicate"
			}
			if warnCode != "" {
				var target *PlanNode
				if len(stack) > 0 {
					target = stack[len(stack)-1]
				} else if root != nil {
					target = root
				}
				if target != nil {
					target.Warnings = appendUniqueStr(target.Warnings, warnCode)
				} else {
					pendingWarnings = appendUniqueStr(pendingWarnings, warnCode)
				}
			}
		case xml.EndElement:
			if t.Name.Local == "ParameterList" {
				inParamList = false
			}
			if t.Name.Local == "RelOp" && len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			if depth > 0 {
				depth--
			}
		}
	}
	return root, params, nil
}

// ParseDeadlockXDL parses deadlock XML with depth limit 64 and XXE rejection.
func ParseDeadlockXDL(raw string, redact bool) (*DeadlockGraph, error) {
	if len(raw) > 256*1024 {
		return nil, errors.New("deadlock XML exceeds 256 KB limit")
	}
	if redact {
		raw = security.RedactDeadlockPayload(raw)
	}
	dec := xml.NewDecoder(bytes.NewBufferString(raw))
	dec.Strict = true
	dec.Entity = map[string]string{}

	g := &DeadlockGraph{}
	depth := 0
	var curProc *DeadlockProcess
	inInputBuf := false
	victimIDs := map[string]bool{}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, errors.New("XML DTD/directive rejected (XXE defense)")
		case xml.StartElement:
			depth++
			if depth > MaxXMLDepth {
				return nil, fmt.Errorf("XML nesting depth exceeds limit %d", MaxXMLDepth)
			}
			switch t.Name.Local {
			case "victimProcess":
				for _, a := range t.Attr {
					if a.Name.Local == "id" {
						victimIDs[a.Value] = true
					}
				}
			case "process":
				p := DeadlockProcess{}
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "id":
						p.ID = a.Value
					case "spid":
						p.SPID = a.Value
					case "status":
						p.Status = a.Value
					case "waittime":
						p.WaitTime = a.Value
					}
				}
				p.IsVictim = victimIDs[p.ID]
				g.Processes = append(g.Processes, p)
				curProc = &g.Processes[len(g.Processes)-1]
			case "inputbuf":
				inInputBuf = true
			case "keylock", "objectlock", "pagelock", "ridlock":
				r := DeadlockResource{Kind: t.Name.Local}
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "objectname":
						r.ObjectName = a.Value
					case "mode":
						r.Mode = a.Value
					}
				}
				g.Resources = append(g.Resources, r)
			}
		case xml.CharData:
			if inInputBuf && curProc != nil {
				curProc.InputBuf += strings.TrimSpace(string(t))
			}
		case xml.EndElement:
			if t.Name.Local == "inputbuf" {
				inInputBuf = false
			}
			if t.Name.Local == "process" {
				curProc = nil
			}
			if depth > 0 {
				depth--
			}
		}
	}
	return g, nil
}

// ParsePGPlanJSON parses PostgreSQL EXPLAIN (FORMAT JSON) output safely.
func ParsePGPlanJSON(raw string) (*PlanNode, error) {
	if len(raw) > 2*1024*1024 {
		return nil, errors.New("plan JSON exceeds 2 MB limit")
	}
	var arr []struct {
		Plan map[string]any `json:"Plan"`
	}
	if err := json.Unmarshal([]byte(raw), &arr); err != nil {
		return nil, err
	}
	if len(arr) == 0 || arr[0].Plan == nil {
		return nil, errors.New("empty PG plan JSON")
	}
	totalCost, _ := arr[0].Plan["Total Cost"].(float64)
	root := convertPGNode(arr[0].Plan, totalCost, 0)
	return &root, nil
}

func convertPGNode(m map[string]any, totalCost float64, depth int) PlanNode {
	if depth > MaxXMLDepth {
		return PlanNode{Operator: "(depth_limit)"}
	}
	n := PlanNode{}
	if nt, ok := m["Node Type"].(string); ok {
		n.Operator = nt
	}
	if rel, ok := m["Relation Name"].(string); ok {
		n.Object = rel
	}
	if tc, ok := m["Total Cost"].(float64); ok && totalCost > 0 {
		n.CostPct = (tc / totalCost) * 100.0
	}
	if er, ok := m["Plan Rows"].(float64); ok {
		n.EstRows = er
	}
	if ar, ok := m["Actual Rows"].(float64); ok {
		n.ActualRows = ar
	}
	if sw, ok := m["Temp Written Blocks"].(float64); ok && sw > 0 {
		n.Warnings = append(n.Warnings, "temp_spill")
	}
	if kids, ok := m["Plans"].([]any); ok {
		for _, k := range kids {
			if km, ok := k.(map[string]any); ok {
				n.Children = append(n.Children, convertPGNode(km, totalCost, depth+1))
			}
		}
	}
	return n
}

func appendUniqueStr(dst []string, val string) []string {
	for _, s := range dst {
		if s == val {
			return dst
		}
	}
	return append(dst, val)
}

// AnalyzePlan parses a Showplan XML or PG EXPLAIN JSON plan and returns static diagnostic insights.
func AnalyzePlan(planFormat, raw string) ([]PlanInsight, *PlanNode, error) {
	var root *PlanNode
	var err error
	if planFormat == "pg_json" {
		root, err = ParsePGPlanJSON(raw)
	} else {
		root, _, err = ParseShowplanXML(raw)
	}
	if err != nil {
		return nil, nil, err
	}
	insights := []PlanInsight{}
	seen := make(map[string]bool)
	add := func(code, sev, op, msg string) {
		key := code + "|" + op
		if seen[key] {
			return
		}
		seen[key] = true
		insights = append(insights, PlanInsight{Code: code, Severity: sev, Operator: op, Message: msg})
	}
	var walk func(n *PlanNode)
	walk = func(n *PlanNode) {
		if n == nil {
			return
		}
		for _, w := range n.Warnings {
			switch w {
			case "implicit_conversion":
				add(w, "high", n.Operator, "Plan-affecting implicit type conversion detected; align predicate and column types.")
			case "tempdb_spill":
				add(w, "high", n.Operator, "Operator spilled intermediate rows to TempDB; check memory grants and row estimates.")
			case "excessive_memory_grant":
				add(w, "medium", n.Operator, "Excessive or suboptimal memory grant warning reported.")
			case "no_join_predicate":
				add(w, "high", n.Operator, "Join operator lacks a join predicate (potential Cartesian product).")
			case "key_lookup":
				add(w, "medium", n.Operator, "Key lookup detected; consider covering INCLUDE columns if high-frequency.")
			case "missing_index":
				add(w, "medium", n.Operator, "Optimizer emitted a missing index hint in the plan XML.")
			case "temp_spill":
				add(w, "high", n.Operator, "PostgreSQL plan spilled temp blocks to disk; review work_mem and indexes.")
			default:
				add(w, "info", n.Operator, "Plan warning: "+w)
			}
		}
		if planFormat == "pg_json" && n.Operator == "Seq Scan" && n.EstRows >= 10000 {
			add("seq_scan_large", "medium", n.Operator, fmt.Sprintf("Sequential scan estimated %.0f rows on %s.", n.EstRows, n.Object))
		}
		for i := range n.Children {
			walk(&n.Children[i])
		}
	}
	walk(root)
	return insights, root, nil
}

// DiffPlans compares two captured query plans by root cost, operators, and warning codes.
func DiffPlans(formatA, rawA, formatB, rawB string) (PlanDiff, error) {
	insA, rootA, err := AnalyzePlan(formatA, rawA)
	if err != nil {
		return PlanDiff{}, fmt.Errorf("plan A: %w", err)
	}
	insB, rootB, err := AnalyzePlan(formatB, rawB)
	if err != nil {
		return PlanDiff{}, fmt.Errorf("plan B: %w", err)
	}
	var out PlanDiff
	if rootA != nil {
		out.CostA = rootA.CostPct
	}
	if rootB != nil {
		out.CostB = rootB.CostPct
	}
	if out.CostA > 0 {
		out.CostDeltaPct = ((out.CostB - out.CostA) / out.CostA) * 100.0
	}
	opsA, opsB := map[string]bool{}, map[string]bool{}
	collectOps(rootA, opsA)
	collectOps(rootB, opsB)
	out.AddedOperators, out.RemovedOperators = setDiff(opsA, opsB)

	wA, wB := map[string]bool{}, map[string]bool{}
	for _, in := range insA {
		wA[in.Code] = true
	}
	for _, in := range insB {
		wB[in.Code] = true
	}
	out.AddedWarnings, out.RemovedWarnings = setDiff(wA, wB)
	return out, nil
}

func collectOps(n *PlanNode, out map[string]bool) {
	if n == nil {
		return
	}
	if n.Operator != "" {
		out[n.Operator] = true
	}
	for i := range n.Children {
		collectOps(&n.Children[i], out)
	}
}

func setDiff(a, b map[string]bool) (added, removed []string) {
	added = []string{}
	removed = []string{}
	for k := range b {
		if !a[k] {
			added = append(added, k)
		}
	}
	for k := range a {
		if !b[k] {
			removed = append(removed, k)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

// DeadlockSignature returns a deterministic 16-char SHA-256 fingerprint for a parsed deadlock graph.
func DeadlockSignature(g *DeadlockGraph) string {
	if g == nil {
		return ""
	}
	parts := make([]string, 0, len(g.Resources)+1)
	for _, r := range g.Resources {
		parts = append(parts, strings.ToLower(r.Kind+":"+r.ObjectName+":"+r.Mode))
	}
	sort.Strings(parts)
	parts = append(parts, fmt.Sprintf("procs=%d", len(g.Processes)))
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:8])
}

// ClassifyTempDBWaitResource decodes SQL Server PAGELATCH_* TempDB allocation pages (2:<file>:<page>).
func ClassifyTempDBWaitResource(waitType, resourceDesc string) string {
	if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(waitType)), "PAGELATCH_") {
		return ""
	}
	fields := strings.Split(strings.TrimSpace(resourceDesc), ":")
	if len(fields) != 3 || fields[0] != "2" {
		return ""
	}
	pageID, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || pageID <= 0 {
		return ""
	}
	switch {
	case pageID == 1 || pageID%8088 == 0:
		return "PFS"
	case pageID == 2 || pageID%511232 == 0:
		return "GAM"
	case pageID == 3 || (pageID > 3 && (pageID-1)%511232 == 0):
		return "SGAM"
	default:
		return ""
	}
}

// BuildReproScript creates an SSMS or psql repro script with redaction enforced by default.
func BuildReproScript(engine, sqlText, paramsJSON string, redact bool) string {
	if redact {
		sqlText = security.RedactSQL(sqlText)
		paramsJSON = security.RedactParamsJSON(paramsJSON)
	}
	var params []security.CompiledParam
	_ = json.Unmarshal([]byte(paramsJSON), &params)

	var b strings.Builder
	if engine == "postgres" {
		b.WriteString("-- db-vitals PostgreSQL repro script (read-only diagnostic export)\n")
		if redact {
			b.WriteString("-- NOTE: literal values are redacted (--redact-literals=true)\n")
		}
		b.WriteString("BEGIN READ ONLY;\n")
		for _, p := range params {
			val := p.Value
			if redact {
				val = "'<redacted:" + strings.ToLower(p.Type) + ">'"
			}
			fmt.Fprintf(&b, "-- param %s (%s) = %s\n", p.Name, p.Type, val)
		}
		b.WriteString(sqlText)
		if !strings.HasSuffix(strings.TrimSpace(sqlText), ";") {
			b.WriteString(";")
		}
		b.WriteString("\nROLLBACK;\n")
		return b.String()
	}

	b.WriteString("-- db-vitals SQL Server SSMS repro script (diagnostic export)\n")
	if redact {
		b.WriteString("-- NOTE: literal values are redacted (--redact-literals=true)\n")
	}
	b.WriteString("SET STATISTICS IO, TIME ON;\n")
	for _, p := range params {
		typ := p.Type
		if typ == "" {
			typ = "nvarchar(max)"
		}
		val := p.Value
		if redact || val == "" {
			val = "NULL /* <redacted:" + strings.ToLower(typ) + "> */"
		}
		name := p.Name
		if !strings.HasPrefix(name, "@") {
			name = "@" + name
		}
		fmt.Fprintf(&b, "DECLARE %s %s = %s;\n", name, typ, val)
	}
	b.WriteString("\n")
	b.WriteString(sqlText)
	b.WriteString("\n")
	return b.String()
}
