SELECT
    (SELECT COUNT(*)::bigint FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')) AS user_table_count,
    COALESCE((SELECT MAX(pg_total_relation_size(c.oid))::double precision / (1024 * 1024 * 1024)
              FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
              WHERE c.relkind IN ('r', 'p') AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')), 0) AS max_relation_gb,
    COALESCE((SELECT MAX(age(c.relfrozenxid))::bigint FROM pg_class c WHERE c.relkind IN ('r', 'm')), 0) AS max_table_xid_age,
    COALESCE((SELECT MAX(mxid_age(c.relminmxid))::bigint FROM pg_class c WHERE c.relkind IN ('r', 'm')), 0) AS max_table_mxid_age,
    (SELECT COUNT(*)::bigint FROM pg_stat_user_tables
     WHERE (n_live_tup + n_dead_tup) > 1000 AND n_dead_tup::double precision / (n_live_tup + n_dead_tup) > 0.20) AS high_dead_tuple_tables,
    (SELECT COUNT(*)::bigint FROM pg_stat_user_tables
     WHERE last_autovacuum IS NULL AND (n_tup_upd + n_tup_del) > 1000) AS never_autovacuumed_tables,
    (SELECT COUNT(*)::bigint FROM pg_database WHERE NOT datistemplate) AS db_count,
    (SELECT COUNT(*)::bigint FROM pg_database WHERE NOT datistemplate AND lower(datcollate) NOT IN ('c', 'c.utf8', 'pg_c_utf8')) AS non_builtin_collation_dbs;
