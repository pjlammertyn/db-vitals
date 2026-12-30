SELECT
    ISNULL(COUNT(*), 0)
FROM sys.dm_db_tuning_recommendations
WHERE type = N'FORCE_LAST_GOOD_PLAN'
  AND JSON_VALUE(state, '$.currentValue') = N'Active';
