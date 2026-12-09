SELECT 'device' AS entity_type, device_id AS entity,
  COUNT(DISTINCT account_id) AS accounts,
  COUNT(*) AS logins,
  SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failures,
  SUM(CASE WHEN mfa_result IN ('sms_bypassed','password_reset') THEN 1 ELSE 0 END) AS mfa_flags
FROM logins GROUP BY device_id HAVING COUNT(DISTINCT account_id) >= 3
UNION ALL
SELECT 'ip' AS entity_type, ip_address AS entity,
  COUNT(DISTINCT account_id) AS accounts,
  COUNT(*) AS logins,
  SUM(CASE WHEN success = 0 THEN 1 ELSE 0 END) AS failures,
  SUM(CASE WHEN mfa_result IN ('sms_bypassed','password_reset') THEN 1 ELSE 0 END) AS mfa_flags
FROM logins GROUP BY ip_address HAVING COUNT(DISTINCT account_id) >= 10
ORDER BY accounts DESC;
