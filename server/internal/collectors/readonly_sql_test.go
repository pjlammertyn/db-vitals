package collectors

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Mandatory CI static read-only SQL & SSH host-key verification gate (docs/development.md §3).
func TestStaticReadOnlySQLAndSSHGuards(t *testing.T) {
	forbiddenSQL := regexp.MustCompile(`(?i)\b(KILL|ALTER|CREATE|DROP|INSERT|UPDATE|DELETE|TRUNCATE|RECONFIGURE|SP_CONFIGURE)\b`)
	forbiddenFreeProc := regexp.MustCompile(`(?i)\bDBCC\s+FREEPROCCACHE\b`)
	lineCommentRE := regexp.MustCompile(`--[^\n]*`)
	blockCommentRE := regexp.MustCompile(`(?s)/\*.*?\*/`)
	singleQuoteRE := regexp.MustCompile(`'(?:''|[^'])*'`)

	checkSQL := func(source, sqlText string) error {
		stripped := blockCommentRE.ReplaceAllString(lineCommentRE.ReplaceAllString(sqlText, ""), "")
		if m := forbiddenFreeProc.FindString(stripped); m != "" {
			return errForbidden(source, m)
		}
		noLits := singleQuoteRE.ReplaceAllString(stripped, "''")
		if m := forbiddenSQL.FindString(noLits); m != "" {
			return errForbidden(source, m)
		}
		return nil
	}

	// Self-test: real DDL command must still be caught while string arg 'CREATE' passes.
	if err := checkSQL("selftest-bad", "CREATE TABLE evil (id int)"); err == nil {
		t.Fatal("static SQL analyzer failed to catch CREATE TABLE")
	}
	if err := checkSQL("selftest-ok", "SELECT has_schema_privilege('public', 'public', 'CREATE')"); err != nil {
		t.Fatalf("static SQL analyzer falsely rejected string literal argument: %v", err)
	}

	// 1. Scan non-test Go files for prohibited SSH callbacks and inline SQL statements.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "InsecureIgnoreHostKey") {
			t.Fatalf("%s references prohibited InsecureIgnoreHostKey", name)
		}
		file, err := parser.ParseFile(fset, name, raw, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			val, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			upper := strings.ToUpper(strings.TrimSpace(val))
			if strings.Contains(upper, "SELECT ") || strings.HasPrefix(upper, "SET ") || strings.HasPrefix(upper, "DBCC ") || strings.HasPrefix(upper, "EXEC ") || strings.HasPrefix(upper, "EXECUTE ") {
				pos := fset.Position(lit.Pos())
				if name == "mssql.go" || name == "postgres.go" {
					t.Errorf("%s:%d contains inline SQL query; move it to sql/ and embed via queries.go", name, pos.Line)
				}
				if err := checkSQL(name+":"+strconv.Itoa(pos.Line), val); err != nil {
					t.Error(err)
				}
			}
			return true
		})
	}

	// 2. Verify every embedded .sql file is non-empty and strictly read-only.
	embeddedCount := 0
	if err := fs.WalkDir(embeddedSQLFS, "sql", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".sql") {
			return err
		}
		b, err := embeddedSQLFS.ReadFile(p)
		if err != nil {
			return err
		}
		text := strings.TrimSpace(string(b))
		if text == "" {
			t.Errorf("embedded SQL file %s is empty", p)
			return nil
		}
		embeddedCount++
		if err := checkSQL("embed:"+p, text); err != nil {
			t.Error(err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if embeddedCount < 85 {
		t.Fatalf("expected at least 85 embedded .sql files, found %d", embeddedCount)
	}

	// 3. Verify disk sql/ matches embeddedSQLFS count (no stray un-embedded .sql files).
	diskCount := 0
	if err := filepath.WalkDir("sql", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".sql") {
			return err
		}
		diskCount++
		if err := checkSQL("disk:"+p, mustReadFile(t, p)); err != nil {
			t.Error(err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if diskCount != embeddedCount {
		t.Fatalf("disk .sql count (%d) != embedded .sql count (%d)", diskCount, embeddedCount)
	}
}

func errForbidden(source, verb string) error {
	return fmt.Errorf("%s contains forbidden SQL verb %q", source, verb)
}

func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestPlatformSkipAndWaits(t *testing.T) {
	if r := PlatformSkipReason("mssql", "azure_sql_db", "running_jobs"); r != "platform_unsupported:azure_sql_db" {
		t.Fatalf("unexpected skip reason: %q", r)
	}
	if r := PlatformSkipReason("mssql", "onprem", "running_jobs"); r != "" {
		t.Fatalf("expected onprem running_jobs enabled, got %q", r)
	}
	if !IsPoisonWait("THREADPOOL") || !IsPoisonWait("RESOURCE_SEMAPHORE") {
		t.Fatal("expected poison waits detected")
	}
	if got := ClassifyWait("LCK_M_X"); got != "Lock" {
		t.Fatalf("expected Lock, got %q", got)
	}
}

func TestXMLSecurityAndReproRedaction(t *testing.T) {
	// Reject XXE DTD.
	if _, _, err := ParseShowplanXML(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><ShowPlanXML/>`); err == nil {
		t.Fatal("expected DTD/XXE XML to be rejected")
	}
	// Reject depth > 64.
	deep := strings.Repeat("<a>", 70) + strings.Repeat("</a>", 70)
	if _, _, err := ParseShowplanXML(deep); err == nil {
		t.Fatal("expected deeply nested XML to be rejected")
	}
	// Repro script redacts literals & params by default.
	repro := BuildReproScript("mssql", "SELECT * FROM users WHERE email = 'secret@example.com' AND id = 99", `[{"name":"@p1","type":"nvarchar","value":"secret"}]`, true)
	if strings.Contains(repro, "secret@example.com") || strings.Contains(repro, "= 99") || strings.Contains(repro, `"secret"`) {
		t.Fatalf("repro script leaked literals: %s", repro)
	}
}

func TestMSSQLErrorLogParsing(t *testing.T) {
	corrHit := []string{
		"Error: 823, Severity: 24, State: 2.",
		"Error: 824, Severity: 24, State: 2.",
		"Error: 825, Severity: 10, State: 1.",
		"Msg 824, Level 24, State 2",
	}
	for _, line := range corrHit {
		if !isMSSQLCorruptionLogLine(line) {
			t.Errorf("expected corruption match for %q", line)
		}
	}
	corrMiss := []string{
		"Listening on port 824 for TDS",
		"Process ID 8230 finished normally",
		"Error: 8230, Severity: 16, State: 1.",
	}
	for _, line := range corrMiss {
		if isMSSQLCorruptionLogLine(line) {
			t.Errorf("expected NO corruption match for %q", line)
		}
	}
	if !isMSSQLCheckDBErrorLine("CHECKDB found 1 allocation errors and 2 consistency errors in database 'AppDB'.") {
		t.Fatal("expected CHECKDB error match")
	}
	if !isMSSQLCheckDBErrorLine("CHECKDB found 0 allocation errors and 3 consistency errors in database 'AppDB'.") {
		t.Fatal("expected CHECKDB consistency error match")
	}
	if isMSSQLCheckDBErrorLine("CHECKDB found 0 allocation errors and 0 consistency errors in database 'AppDB'.") {
		t.Fatal("expected clean CHECKDB line NOT to match error")
	}
}

func TestPlanInsightsDiffDeadlockSignatureAndTempDBClassifier(t *testing.T) {
	xmlA := `<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan">
		<BatchSequence><Batch><Statements><StmtSimple><QueryPlan>
			<MissingIndexes><MissingIndexGroup/></MissingIndexes>
			<RelOp PhysicalOp="Nested Loops" EstimatedTotalSubtreeCost="10.0" EstimateRows="50">
				<Warnings><PlanAffectingConvert ConvertIssue="Seek Plan" Expression="CONVERT_IMPLICIT(int, x)"/></Warnings>
				<RelOp PhysicalOp="Key Lookup" EstimatedTotalSubtreeCost="4.0" EstimateRows="50"/>
				<RelOp PhysicalOp="Sort" EstimatedTotalSubtreeCost="6.0" EstimateRows="50">
					<Warnings><SpillToTempDb SpillLevel="1"/></Warnings>
				</RelOp>
			</RelOp>
		</QueryPlan></StmtSimple></Statements></Batch></BatchSequence>
	</ShowPlanXML>`
	xmlB := `<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan">
		<BatchSequence><Batch><Statements><StmtSimple><QueryPlan>
			<RelOp PhysicalOp="Index Seek" EstimatedTotalSubtreeCost="2.0" EstimateRows="50"/>
		</QueryPlan></StmtSimple></Statements></Batch></BatchSequence>
	</ShowPlanXML>`

	ins, _, err := AnalyzePlan("mssql_xml", xmlA)
	if err != nil {
		t.Fatalf("AnalyzePlan xmlA failed: %v", err)
	}
	codes := map[string]bool{}
	for _, in := range ins {
		codes[in.Code] = true
	}
	for _, want := range []string{"implicit_conversion", "tempdb_spill", "key_lookup", "missing_index"} {
		if !codes[want] {
			t.Errorf("expected insight %q, got %+v", want, ins)
		}
	}

	pgJSON := `[{"Plan":{"Node Type":"Seq Scan","Relation Name":"events","Total Cost":500.0,"Plan Rows":50000,"Temp Written Blocks":12}}]`
	pgIns, _, err := AnalyzePlan("pg_json", pgJSON)
	if err != nil {
		t.Fatalf("AnalyzePlan pg_json failed: %v", err)
	}
	pgCodes := map[string]bool{}
	for _, in := range pgIns {
		pgCodes[in.Code] = true
	}
	if !pgCodes["temp_spill"] || !pgCodes["seq_scan_large"] {
		t.Fatalf("expected temp_spill and seq_scan_large for PG JSON, got %+v", pgIns)
	}

	diff, err := DiffPlans("mssql_xml", xmlA, "mssql_xml", xmlB)
	if err != nil {
		t.Fatalf("DiffPlans failed: %v", err)
	}
	if diff.CostA != 10.0 || diff.CostB != 2.0 || diff.CostDeltaPct != -80.0 {
		t.Fatalf("unexpected cost diff: %+v", diff)
	}
	if len(diff.AddedOperators) != 1 || diff.AddedOperators[0] != "Index Seek" {
		t.Fatalf("expected added Index Seek, got %+v", diff.AddedOperators)
	}
	if len(diff.RemovedWarnings) < 3 {
		t.Fatalf("expected removed warnings, got %+v", diff.RemovedWarnings)
	}

	g1 := &DeadlockGraph{
		Processes: []DeadlockProcess{{ID: "p1"}, {ID: "p2"}},
		Resources: []DeadlockResource{{Kind: "keylock", ObjectName: "dbo.A", Mode: "X"}, {Kind: "keylock", ObjectName: "dbo.B", Mode: "U"}},
	}
	g2 := &DeadlockGraph{
		Processes: []DeadlockProcess{{ID: "p9"}, {ID: "p8"}},
		Resources: []DeadlockResource{{Kind: "keylock", ObjectName: "dbo.B", Mode: "U"}, {Kind: "keylock", ObjectName: "dbo.A", Mode: "X"}},
	}
	sig1 := DeadlockSignature(g1)
	sig2 := DeadlockSignature(g2)
	if len(sig1) != 16 || sig1 != sig2 {
		t.Fatalf("expected deterministic 16-char signature, got %q vs %q", sig1, sig2)
	}

	cases := []struct {
		wt, res, want string
	}{
		{"PAGELATCH_UP", "2:1:1", "PFS"},
		{"PAGELATCH_EX", "2:1:2", "GAM"},
		{"PAGELATCH_SH", "2:1:3", "SGAM"},
		{"PAGELATCH_UP", "2:3:8088", "PFS"},
		{"PAGELATCH_EX", "5:1:1", ""},
		{"LCK_M_X", "2:1:1", ""},
	}
	for _, tc := range cases {
		if got := ClassifyTempDBWaitResource(tc.wt, tc.res); got != tc.want {
			t.Errorf("ClassifyTempDBWaitResource(%q, %q) = %q, want %q", tc.wt, tc.res, got, tc.want)
		}
	}
}

func TestMSSQLOverviewRequestsFiltersUserSessions(t *testing.T) {
	for _, want := range []string{
		"sys.dm_exec_sessions",
		"is_user_process = 1",
		"@@SPID",
		"ISNULL(SUM(",
		"'db-vitals'",
	} {
		if !strings.Contains(sqlMSSQLOverviewRequests, want) {
			t.Errorf("sqlMSSQLOverviewRequests missing %q: %s", want, sqlMSSQLOverviewRequests)
		}
	}
	if !strings.Contains(sqlMSSQLOverviewCPU, "RING_BUFFER_SCHEDULER_MONITOR") || !strings.Contains(sqlMSSQLOverviewCPU, "cpu_count") {
		t.Fatalf("sqlMSSQLOverviewCPU missing expected ring buffer/cpu_count markers: %s", sqlMSSQLOverviewCPU)
	}
	if !strings.Contains(sqlMSSQLOverviewBCHR, "Buffer cache hit ratio") {
		t.Fatalf("sqlMSSQLOverviewBCHR missing expected counter name: %s", sqlMSSQLOverviewBCHR)
	}
	if !strings.Contains(sqlPGOverviewActivity, "'db-vitals'") || !strings.Contains(sqlPGOverviewActivity, "application_name") {
		t.Fatalf("sqlPGOverviewActivity missing expected application_name='db-vitals' marker: %s", sqlPGOverviewActivity)
	}
}
