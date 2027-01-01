package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "github.com/microsoft/go-mssqldb"

	"db-vitals/server/internal/config"
	"db-vitals/server/internal/security"
)

type simConfig struct {
	engine           string
	dsnEnv           string
	profile          string
	workers          int
	duration         time.Duration
	seedRows         int
	blockingEvery    time.Duration
	blockingHold     time.Duration
	deadlocks        bool
	allowNonLoopback bool
	allowedHosts     string
	reset            bool

	// Multi-target Web GUI / control plane mode
	httpAddr    string
	webDir      string
	pgDSNEnv    string
	mssqlDSNEnv string
	autostart   bool
}

type stats struct {
	ops       atomic.Int64
	errors    atomic.Int64
	blocks    atomic.Int64
	deadlocks atomic.Int64
}

var (
	regions  = []string{"us-east", "us-west", "eu-central", "ap-south"}
	statuses = []string{"pending", "paid", "shipped", "refunded"}
)

func main() {
	cfg := parseFlags(os.Args[1:])
	if err := run(cfg); err != nil {
		fmt.Fprintf(os.Stderr, "db-vitals-loadsim failed: %s\n", security.ScrubLogString(err.Error()))
		os.Exit(1)
	}
}

func parseFlags(args []string) simConfig {
	fs := flag.NewFlagSet("db-vitals-loadsim", flag.ExitOnError)
	var cfg simConfig
	fs.StringVar(&cfg.engine, "engine", "", "Legacy CLI mode target engine: postgres|mssql")
	fs.StringVar(&cfg.dsnEnv, "dsn-env", "", "Env var holding read-write test DSN (default LOADSIM_PG_DSN / LOADSIM_MSSQL_DSN)")
	fs.StringVar(&cfg.profile, "profile", "all", "Legacy CLI workload profile: all|mixed|oltp|blocking|reporting|tempdb")
	fs.IntVar(&cfg.workers, "workers", 6, "Concurrent workload goroutines (CLI mode)")
	fs.DurationVar(&cfg.duration, "duration", 0, "Total run duration (0 = until SIGINT/SIGTERM)")
	fs.IntVar(&cfg.seedRows, "seed-rows", 10000, "Initial rows seeded into sim_orders (CLI mode)")
	fs.DurationVar(&cfg.blockingEvery, "blocking-every", 30*time.Second, "Interval between simulated blocking incidents")
	fs.DurationVar(&cfg.blockingHold, "blocking-hold", 5*time.Second, "Duration lead blocker holds row lock on id=1")
	fs.BoolVar(&cfg.deadlocks, "deadlocks", false, "Enable periodic 2-row deadlock simulation")
	fs.BoolVar(&cfg.allowNonLoopback, "allow-non-loopback", false, "Explicitly allow non-loopback test hosts")
	fs.StringVar(&cfg.allowedHosts, "allowed-hosts", "", "Comma-separated extra test hostnames allowed alongside loopback (e.g. postgres,mssql)")
	fs.BoolVar(&cfg.reset, "reset", false, "Drop and recreate simulation tables before seeding (CLI mode)")

	fs.StringVar(&cfg.httpAddr, "http-addr", "", "Start multi-target Web GUI/API server on this address (e.g. 127.0.0.1:18080)")
	fs.StringVar(&cfg.webDir, "web-dir", "", "Directory serving built Load Simulator Lit SPA (dist-loadsim)")
	fs.StringVar(&cfg.pgDSNEnv, "pg-dsn-env", "LOADSIM_PG_DSN", "Env var holding PostgreSQL Pagila read-write DSN (Web mode)")
	fs.StringVar(&cfg.mssqlDSNEnv, "mssql-dsn-env", "LOADSIM_MSSQL_DSN", "Env var holding SQL Server Northwind read-write DSN (Web mode)")
	fs.BoolVar(&cfg.autostart, "autostart", false, "Automatically start OLTP Balanced preset on launch (Web mode)")
	_ = fs.Parse(args)
	return cfg
}

func parseAllowedHosts(raw string) []string {
	var out []string
	for _, h := range strings.Split(raw, ",") {
		if trimmed := strings.TrimSpace(h); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func run(cfg simConfig) error {
	allowedHosts := parseAllowedHosts(cfg.allowedHosts)

	if strings.TrimSpace(cfg.httpAddr) != "" {
		pgDSN, err := config.ResolveSecret(cfg.pgDSNEnv)
		if err != nil {
			return err
		}
		if pgDSN != "" {
			if err := validateTargetDSN("postgres", pgDSN, cfg.allowNonLoopback, allowedHosts); err != nil {
				return fmt.Errorf("postgres DSN rejected: %w", err)
			}
		}
		mssqlDSN, err := config.ResolveSecret(cfg.mssqlDSNEnv)
		if err != nil {
			return err
		}
		if mssqlDSN != "" {
			if err := validateTargetDSN("mssql", mssqlDSN, cfg.allowNonLoopback, allowedHosts); err != nil {
				return fmt.Errorf("mssql DSN rejected: %w", err)
			}
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		return runHTTPServer(ctx, cfg.httpAddr, cfg.webDir, pgDSN, mssqlDSN, cfg.autostart)
	}

	cfg.engine = strings.ToLower(strings.TrimSpace(cfg.engine))
	if cfg.engine == "" {
		pgSet := os.Getenv("LOADSIM_PG_DSN") != "" || os.Getenv("LOADSIM_PG_DSN_FILE") != ""
		msSet := os.Getenv("LOADSIM_MSSQL_DSN") != "" || os.Getenv("LOADSIM_MSSQL_DSN_FILE") != ""
		switch {
		case pgSet && !msSet:
			cfg.engine = "postgres"
		case msSet && !pgSet:
			cfg.engine = "mssql"
		}
	}
	if cfg.engine != "postgres" && cfg.engine != "mssql" {
		return errors.New("specify --http-addr for Web GUI mode or --engine=postgres|mssql (or set only one of LOADSIM_PG_DSN / LOADSIM_MSSQL_DSN) for CLI mode")
	}
	cfg.profile = strings.ToLower(strings.TrimSpace(cfg.profile))
	switch cfg.profile {
	case "all", "mixed", "oltp", "blocking", "reporting", "tempdb":
	default:
		return fmt.Errorf("invalid --profile %q", cfg.profile)
	}
	if cfg.workers < 1 || cfg.workers > 64 {
		return errors.New("--workers must be between 1 and 64")
	}
	if cfg.seedRows < 10 {
		cfg.seedRows = 10
	}
	if cfg.dsnEnv == "" {
		if cfg.engine == "postgres" {
			cfg.dsnEnv = "LOADSIM_PG_DSN"
		} else {
			cfg.dsnEnv = "LOADSIM_MSSQL_DSN"
		}
	}

	dsn, err := config.ResolveSecret(cfg.dsnEnv)
	if err != nil {
		return err
	}
	if dsn == "" {
		return fmt.Errorf("env var %s (or %s_FILE) is empty or unset", cfg.dsnEnv, cfg.dsnEnv)
	}
	if err := validateTargetDSN(cfg.engine, dsn, cfg.allowNonLoopback, allowedHosts); err != nil {
		return err
	}

	driverName := "pgx"
	if cfg.engine == "mssql" {
		driverName = "sqlserver"
	}
	db, err := sql.Open(driverName, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	db.SetMaxOpenConns(cfg.workers + 8)
	db.SetMaxIdleConns(cfg.workers + 4)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if cfg.duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.duration)
		defer cancel()
	}

	pingCtx, pingCancel := context.WithTimeout(ctx, 10*time.Second)
	if err := db.PingContext(pingCtx); err != nil {
		pingCancel()
		return fmt.Errorf("database ping failed: %w", err)
	}
	pingCancel()

	fmt.Printf("db-vitals-loadsim: preparing %s schema (reset=%t, seed_rows=%d)\n", cfg.engine, cfg.reset, cfg.seedRows)
	if err := prepareSchema(ctx, db, cfg.engine, cfg.seedRows, cfg.reset); err != nil {
		return fmt.Errorf("prepare schema: %w", err)
	}

	var st stats
	var wg sync.WaitGroup

	enableOLTP := cfg.profile == "all" || cfg.profile == "mixed" || cfg.profile == "oltp"
	enableReport := cfg.profile == "all" || cfg.profile == "mixed" || cfg.profile == "reporting"
	enableTempDB := cfg.profile == "all" || cfg.profile == "mixed" || cfg.profile == "tempdb"
	enableBlocking := cfg.profile == "all" || cfg.profile == "mixed" || cfg.profile == "blocking"

	for i := 0; i < cfg.workers; i++ {
		role := "oltp"
		switch {
		case enableReport && !enableOLTP && !enableTempDB:
			role = "reporting"
		case enableTempDB && !enableOLTP && !enableReport:
			role = "tempdb"
		case enableOLTP && enableReport && i%4 == 1:
			role = "reporting"
		case enableTempDB && i%5 == 2:
			role = "tempdb"
		case !enableOLTP:
			continue
		}
		wg.Add(1)
		go func(kind string) {
			defer wg.Done()
			runWorker(ctx, db, cfg.engine, kind, &st)
		}(role)
	}

	if enableBlocking {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runBlockingLoop(ctx, db, cfg.engine, cfg.blockingEvery, cfg.blockingHold, &st)
		}()
	}

	if cfg.deadlocks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			runDeadlockLoop(ctx, db, cfg.engine, 45*time.Second, &st)
		}()
	}

	fmt.Printf("db-vitals-loadsim: running profile=%s workers=%d deadlocks=%t (Ctrl+C to stop)\n", cfg.profile, cfg.workers, cfg.deadlocks)
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	var prevOps int64
	lastTick := time.Now()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			fmt.Printf("db-vitals-loadsim: stopped total_ops=%d errors=%d blocks=%d deadlocks=%d\n",
				st.ops.Load(), st.errors.Load(), st.blocks.Load(), st.deadlocks.Load())
			return nil
		case now := <-ticker.C:
			curOps := st.ops.Load()
			rate := float64(curOps-prevOps) / now.Sub(lastTick).Seconds()
			prevOps = curOps
			lastTick = now
			fmt.Printf("[%s] ops=%d (%.1f/s) errors=%d blocks=%d deadlocks=%d\n",
				now.UTC().Format("15:04:05"), curOps, rate, st.errors.Load(), st.blocks.Load(), st.deadlocks.Load())
		}
	}
}

// validateLoopbackDSN refuses non-loopback hosts unless allowNonLoopback is explicitly true.
func validateLoopbackDSN(engine, dsn string, allowNonLoopback bool) error {
	return validateTargetDSN(engine, dsn, allowNonLoopback, nil)
}

// validateTargetDSN allows loopback hosts plus explicit container/test hostnames in allowedHosts.
func validateTargetDSN(engine, dsn string, allowNonLoopback bool, allowedHosts []string) error {
	if allowNonLoopback {
		return nil
	}
	host := extractDSNHost(engine, dsn)
	if host == "" {
		return errors.New("could not determine database host from DSN; pass --allow-non-loopback only for approved test targets")
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	for _, allowed := range allowedHosts {
		if strings.EqualFold(host, allowed) {
			return nil
		}
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("refusing non-loopback loadsim target host %q (pass --allowed-hosts or --allow-non-loopback to override)", host)
}

func extractDSNHost(engine, dsn string) string {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") || strings.HasPrefix(lower, "sqlserver://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return ""
		}
		return u.Hostname()
	}
	sep := " "
	if engine == "mssql" || strings.Contains(dsn, ";") {
		sep = ";"
	}
	for _, part := range strings.Split(dsn, sep) {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(kv[0]))
		v := strings.TrimSpace(kv[1])
		if k == "host" || k == "server" || k == "data source" {
			v = strings.TrimPrefix(v, "tcp:")
			if idx := strings.IndexByte(v, ','); idx > 0 {
				v = v[:idx]
			}
			if h, _, err := net.SplitHostPort(v); err == nil {
				return h
			}
			return strings.Trim(v, "[]")
		}
	}
	return ""
}

func prepareSchema(ctx context.Context, db *sql.DB, engine string, seedRows int, reset bool) error {
	if engine == "postgres" {
		if reset {
			for _, q := range []string{
				`DROP TABLE IF EXISTS sim_orders`,
				`DROP TABLE IF EXISTS sim_accounts`,
			} {
				if _, err := db.ExecContext(ctx, q); err != nil {
					return err
				}
			}
		}
		ddls := []string{
			`CREATE TABLE IF NOT EXISTS sim_accounts (
				id INT PRIMARY KEY,
				owner_email TEXT NOT NULL,
				balance_cents BIGINT NOT NULL,
				updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
			)`,
			`CREATE TABLE IF NOT EXISTS sim_orders (
				id BIGSERIAL PRIMARY KEY,
				account_id INT NOT NULL,
				status TEXT NOT NULL,
				region TEXT NOT NULL,
				amount_cents INT NOT NULL,
				payload TEXT NOT NULL,
				created_at TIMESTAMPTZ NOT NULL DEFAULT now()
			)`,
			`CREATE INDEX IF NOT EXISTS idx_sim_orders_unused ON sim_orders (payload)`,
		}
		for _, q := range ddls {
			if _, err := db.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		var acctCount int
		_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sim_accounts`).Scan(&acctCount)
		if acctCount < 200 {
			for i := 1; i <= 200; i++ {
				_, _ = db.ExecContext(ctx,
					`INSERT INTO sim_accounts (id, owner_email, balance_cents) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
					i, fmt.Sprintf("user%d@example.test", i), int64(100000+i*100))
			}
		}
		var ordCount int
		_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sim_orders`).Scan(&ordCount)
		for i := ordCount; i < seedRows; i++ {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			_, err := db.ExecContext(ctx,
				`INSERT INTO sim_orders (account_id, status, region, amount_cents, payload) VALUES ($1, $2, $3, $4, $5)`,
				1+randInt(200), statuses[randInt(len(statuses))], regions[randInt(len(regions))],
				100+randInt(50000), fmt.Sprintf("order-seed-%d-token-payload", i))
			if err != nil {
				return err
			}
		}
		return nil
	}

	if reset {
		_, _ = db.ExecContext(ctx, `IF OBJECT_ID('dbo.sim_orders', 'U') IS NOT NULL DROP TABLE dbo.sim_orders;`)
		_, _ = db.ExecContext(ctx, `IF OBJECT_ID('dbo.sim_accounts', 'U') IS NOT NULL DROP TABLE dbo.sim_accounts;`)
	}
	mssqlDDLs := []string{
		`IF OBJECT_ID('dbo.sim_accounts', 'U') IS NULL
		CREATE TABLE dbo.sim_accounts (
			id INT NOT NULL PRIMARY KEY,
			owner_email NVARCHAR(128) NOT NULL,
			balance_cents BIGINT NOT NULL,
			updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
		);`,
		`IF OBJECT_ID('dbo.sim_orders', 'U') IS NULL
		CREATE TABLE dbo.sim_orders (
			id BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,
			account_id INT NOT NULL,
			status NVARCHAR(32) NOT NULL,
			region NVARCHAR(32) NOT NULL,
			amount_cents INT NOT NULL,
			payload NVARCHAR(200) NOT NULL,
			created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
		);`,
		`IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'idx_sim_orders_unused' AND object_id = OBJECT_ID('dbo.sim_orders'))
		CREATE INDEX idx_sim_orders_unused ON dbo.sim_orders (payload);`,
	}
	for _, q := range mssqlDDLs {
		if _, err := db.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	var acctCount int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dbo.sim_accounts`).Scan(&acctCount)
	if acctCount < 200 {
		for i := 1; i <= 200; i++ {
			_, _ = db.ExecContext(ctx,
				`IF NOT EXISTS (SELECT 1 FROM dbo.sim_accounts WHERE id = @p1) INSERT INTO dbo.sim_accounts (id, owner_email, balance_cents) VALUES (@p1, @p2, @p3);`,
				i, fmt.Sprintf("user%d@example.test", i), int64(100000+i*100))
		}
	}
	var ordCount int
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM dbo.sim_orders`).Scan(&ordCount)
	for i := ordCount; i < seedRows; i++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, err := db.ExecContext(ctx,
			`INSERT INTO dbo.sim_orders (account_id, status, region, amount_cents, payload) VALUES (@p1, @p2, @p3, @p4, @p5);`,
			1+randInt(200), statuses[randInt(len(statuses))], regions[randInt(len(regions))],
			100+randInt(50000), fmt.Sprintf("order-seed-%d-token-payload", i))
		if err != nil {
			return err
		}
	}
	return nil
}

func runWorker(ctx context.Context, db *sql.DB, engine, kind string, st *stats) {
	for ctx.Err() == nil {
		var err error
		switch kind {
		case "reporting":
			err = doReporting(ctx, db, engine)
		case "tempdb":
			err = doTempDB(ctx, db, engine)
		default:
			err = doOLTP(ctx, db, engine)
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			st.errors.Add(1)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		st.ops.Add(1)
		time.Sleep(time.Duration(20+randInt(80)) * time.Millisecond)
	}
}

func doOLTP(ctx context.Context, db *sql.DB, engine string) error {
	op := randInt(10)
	acctID := 4 + randInt(196)
	if engine == "postgres" {
		switch {
		case op < 4:
			var bal int64
			return db.QueryRowContext(ctx, `SELECT balance_cents FROM sim_accounts WHERE id = $1`, acctID).Scan(&bal)
		case op < 7:
			_, err := db.ExecContext(ctx,
				`INSERT INTO sim_orders (account_id, status, region, amount_cents, payload) VALUES ($1, $2, $3, $4, $5)`,
				acctID, statuses[randInt(len(statuses))], regions[randInt(len(regions))],
				100+randInt(20000), fmt.Sprintf("live-acct-%d-secret-%d", acctID, randInt(999999)))
			return err
		case op < 9:
			_, err := db.ExecContext(ctx,
				`UPDATE sim_accounts SET balance_cents = balance_cents + $1, updated_at = now() WHERE id = $2`,
				randInt(500)-200, acctID)
			return err
		default:
			_, err := db.ExecContext(ctx,
				`DELETE FROM sim_orders WHERE id IN (SELECT id FROM sim_orders WHERE status = $1 LIMIT 5)`,
				statuses[randInt(len(statuses))])
			return err
		}
	}
	switch {
	case op < 4:
		var bal int64
		return db.QueryRowContext(ctx, `SELECT balance_cents FROM dbo.sim_accounts WHERE id = @p1`, acctID).Scan(&bal)
	case op < 7:
		_, err := db.ExecContext(ctx,
			`INSERT INTO dbo.sim_orders (account_id, status, region, amount_cents, payload) VALUES (@p1, @p2, @p3, @p4, @p5)`,
			acctID, statuses[randInt(len(statuses))], regions[randInt(len(regions))],
			100+randInt(20000), fmt.Sprintf("live-acct-%d-secret-%d", acctID, randInt(999999)))
		return err
	case op < 9:
		_, err := db.ExecContext(ctx,
			`UPDATE dbo.sim_accounts SET balance_cents = balance_cents + @p1, updated_at = SYSUTCDATETIME() WHERE id = @p2`,
			randInt(500)-200, acctID)
		return err
	default:
		_, err := db.ExecContext(ctx,
			`DELETE TOP (5) FROM dbo.sim_orders WHERE status = @p1`,
			statuses[randInt(len(statuses))])
		return err
	}
}

func doReporting(ctx context.Context, db *sql.DB, engine string) error {
	region := regions[randInt(len(regions))]
	var rows *sql.Rows
	var err error
	if engine == "postgres" {
		rows, err = db.QueryContext(ctx, `
			SELECT region, status, COUNT(*), COALESCE(SUM(amount_cents), 0)
			FROM sim_orders
			WHERE region = $1
			GROUP BY region, status
			ORDER BY SUM(amount_cents) DESC
		`, region)
	} else {
		rows, err = db.QueryContext(ctx, `
			SELECT region, status, COUNT(*), ISNULL(SUM(CAST(amount_cents AS BIGINT)), 0)
			FROM dbo.sim_orders
			WHERE region = @p1
			GROUP BY region, status
			ORDER BY SUM(CAST(amount_cents AS BIGINT)) DESC
		`, region)
	}
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var r, s string
		var cnt, sum int64
		if err := rows.Scan(&r, &s, &cnt, &sum); err != nil {
			return err
		}
	}
	return rows.Err()
}

func doTempDB(ctx context.Context, db *sql.DB, engine string) error {
	if engine == "postgres" {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, `SET LOCAL work_mem = '64kB'`); err != nil {
			return err
		}
		var n int64
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM (
				SELECT id, md5(id::text) AS h FROM generate_series(1, 25000) AS id ORDER BY h
			) s
		`).Scan(&n); err != nil {
			return err
		}
		return tx.Commit()
	}
	var cnt int
	return db.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM (
			SELECT TOP 5000 o.id, o.payload
			FROM dbo.sim_orders o
			ORDER BY o.payload DESC, o.amount_cents DESC
		) x
	`).Scan(&cnt)
}

func runBlockingLoop(ctx context.Context, db *sql.DB, engine string, every, hold time.Duration, st *stats) {
	if every <= 0 {
		every = 30 * time.Second
	}
	if hold <= 0 {
		hold = 5 * time.Second
	}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			st.blocks.Add(1)
			triggerBlocking(ctx, db, engine, hold)
		}
	}
}

func triggerBlocking(ctx context.Context, db *sql.DB, engine string, hold time.Duration) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return
	}
	updateSQL := `UPDATE sim_accounts SET balance_cents = balance_cents + 1 WHERE id = 1`
	if engine == "mssql" {
		updateSQL = `UPDATE dbo.sim_accounts SET balance_cents = balance_cents + 1 WHERE id = 1`
	}
	if _, err := tx.ExecContext(ctx, updateSQL); err != nil {
		_ = tx.Rollback()
		return
	}
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			vCtx, cancel := context.WithTimeout(ctx, hold+5*time.Second)
			defer cancel()
			_, _ = db.ExecContext(vCtx, updateSQL)
		}()
	}
	timer := time.NewTimer(hold)
	select {
	case <-ctx.Done():
		timer.Stop()
	case <-timer.C:
	}
	_ = tx.Commit()
	wg.Wait()
}

func runDeadlockLoop(ctx context.Context, db *sql.DB, engine string, every time.Duration, st *stats) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				if triggerDeadlockPair(ctx, db, engine, 2, 3) {
					st.deadlocks.Add(1)
				}
			}()
			go func() {
				defer wg.Done()
				if triggerDeadlockPair(ctx, db, engine, 3, 2) {
					st.deadlocks.Add(1)
				}
			}()
			wg.Wait()
		}
	}
}

func triggerDeadlockPair(ctx context.Context, db *sql.DB, engine string, firstID, secondID int) bool {
	dCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	tx, err := db.BeginTx(dCtx, nil)
	if err != nil {
		return false
	}
	defer func() { _ = tx.Rollback() }()
	stmt := `UPDATE sim_accounts SET balance_cents = balance_cents + 1 WHERE id = $1`
	if engine == "mssql" {
		stmt = `UPDATE dbo.sim_accounts SET balance_cents = balance_cents + 1 WHERE id = @p1`
	}
	if _, err := tx.ExecContext(dCtx, stmt, firstID); err != nil {
		return isDeadlockErr(err)
	}
	time.Sleep(150 * time.Millisecond)
	if _, err := tx.ExecContext(dCtx, stmt, secondID); err != nil {
		return isDeadlockErr(err)
	}
	if err := tx.Commit(); err != nil {
		return isDeadlockErr(err)
	}
	return false
}

func isDeadlockErr(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "deadlock") || strings.Contains(msg, "40p01") || strings.Contains(msg, "1205")
}
