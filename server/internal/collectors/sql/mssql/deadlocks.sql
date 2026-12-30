WITH xe AS (
    SELECT CAST(st.target_data AS XML) AS xdata
    FROM sys.dm_xe_sessions s
    INNER JOIN sys.dm_xe_session_targets st
        ON s.address = st.event_session_address
    WHERE s.name = N'system_health'
      AND st.target_name = N'ring_buffer'
)
SELECT TOP 25
    ISNULL(ev.n.value('@timestamp', 'NVARCHAR(64)'), N''),
    ISNULL(CAST(ev.n.query('(data[@name="xml_report"]/value/deadlock)[1]') AS NVARCHAR(MAX)), N'')
FROM xe
CROSS APPLY xe.xdata.nodes('RingBufferTarget/event[@name="xml_deadlock_report"]') AS ev(n)
ORDER BY ev.n.value('@timestamp', 'NVARCHAR(64)') DESC;
