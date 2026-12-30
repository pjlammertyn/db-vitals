SELECT
    datname,
    pg_database_size(datname)::float / (1024 * 1024),
    age(datfrozenxid)::bigint
FROM pg_database
WHERE NOT datistemplate;
