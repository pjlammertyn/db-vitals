SELECT
    CAST(j.job_id AS NVARCHAR(64)),
    j.name,
    CASE
        WHEN ja.start_execution_date IS NOT NULL AND ja.stop_execution_date IS NULL THEN 'running'
        WHEN lh.run_status = 0 THEN 'failed'
        WHEN lh.run_status = 1 THEN 'succeeded'
        WHEN lh.run_status = 2 THEN 'retry'
        WHEN lh.run_status = 3 THEN 'canceled'
        ELSE 'unknown'
    END,
    CASE
        WHEN lh.run_status = 0 THEN 'failed'
        WHEN lh.run_status = 1 THEN 'succeeded'
        WHEN lh.run_status = 2 THEN 'retry'
        WHEN lh.run_status = 3 THEN 'canceled'
        ELSE 'unknown'
    END,
    ISNULL(((lh.run_duration / 10000) * 3600) + (((lh.run_duration / 100) % 100) * 60) + (lh.run_duration % 100), 0)
FROM msdb.dbo.sysjobs j
OUTER APPLY (
    SELECT TOP 1 a.start_execution_date, a.stop_execution_date
    FROM msdb.dbo.sysjobactivity a
    WHERE a.job_id = j.job_id
      AND a.session_id = (SELECT MAX(session_id) FROM msdb.dbo.syssessions)
    ORDER BY a.start_execution_date DESC
) ja
OUTER APPLY (
    SELECT TOP 1 h.run_status, h.run_duration
    FROM msdb.dbo.sysjobhistory h
    WHERE h.job_id = j.job_id
      AND h.step_id = 0
    ORDER BY h.instance_id DESC
) lh
WHERE j.enabled = 1;
