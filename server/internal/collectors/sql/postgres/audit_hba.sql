SELECT
    COUNT(*) FILTER (WHERE auth_method = 'trust' AND COALESCE(address, '') NOT IN ('', '127.0.0.1', '::1', 'localhost', '127.0.0.1/32', '::1/128'))::bigint AS remote_trust_rules,
    COUNT(*) FILTER (WHERE auth_method = 'md5')::bigint AS md5_rules
FROM pg_hba_file_rules
WHERE error IS NULL;
