package main

import "testing"

func TestValidateLoopbackDSN(t *testing.T) {
	allowed := []struct {
		engine string
		dsn    string
	}{
		{"postgres", "postgres://sim:pass@127.0.0.1:15432/dbvitals_test?sslmode=disable"},
		{"postgres", "postgres://sim:pass@localhost:5432/dbvitals_test"},
		{"postgres", "postgres://sim:pass@[::1]:5432/dbvitals_test"},
		{"postgres", "host=127.0.0.1 port=15432 user=sim dbname=dbvitals_test"},
		{"mssql", "sqlserver://sim:pass@127.0.0.1:11433?database=dbvitals_test"},
		{"mssql", "server=127.0.0.1,11433;user id=sim;database=dbvitals_test"},
		{"mssql", "server=localhost;user id=sim;database=dbvitals_test"},
	}
	for _, tc := range allowed {
		if err := validateLoopbackDSN(tc.engine, tc.dsn, false); err != nil {
			t.Errorf("expected loopback DSN allowed (%s %q), got: %v", tc.engine, tc.dsn, err)
		}
	}

	rejected := []struct {
		engine string
		dsn    string
	}{
		{"postgres", "postgres://sim:pass@10.0.0.5:5432/prod"},
		{"postgres", "host=prod-db.internal port=5432 user=sim"},
		{"mssql", "sqlserver://sim:pass@192.168.1.50:1433?database=prod"},
		{"mssql", "server=sql.example.com,1433;user id=sim"},
	}
	for _, tc := range rejected {
		if err := validateLoopbackDSN(tc.engine, tc.dsn, false); err == nil {
			t.Errorf("expected non-loopback DSN rejected (%s %q)", tc.engine, tc.dsn)
		}
		if err := validateLoopbackDSN(tc.engine, tc.dsn, true); err != nil {
			t.Errorf("expected non-loopback DSN allowed with override (%s %q): %v", tc.engine, tc.dsn, err)
		}
	}
}
