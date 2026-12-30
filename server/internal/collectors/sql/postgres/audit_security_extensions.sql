SELECT
    (SELECT COUNT(*)::bigint FROM pg_roles WHERE rolsuper AND rolcanlogin) AS superuser_logins,
    has_schema_privilege('public', 'public', 'CREATE') AS public_schema_create,
    (SELECT COUNT(*)::bigint FROM pg_available_extensions WHERE installed_version IS NOT NULL AND default_version IS NOT NULL AND installed_version <> default_version) AS outdated_extensions,
    (SELECT COUNT(*)::bigint FROM pg_extension WHERE extname = 'pgaudit') AS has_pgaudit;
