CREATE OR REPLACE TABLE ring_accounts AS
SELECT DISTINCT f.ring_type, l.account_id
FROM logins l
JOIN flagged_entities f
  ON (f.entity_type = 'device' AND l.device_id = f.entity)
  OR (f.entity_type = 'ip' AND l.ip_address = f.entity);

CREATE OR REPLACE TABLE lone_alerts AS
SELECT login_id, account_id, timestamp, ip_address, device_id,
       country, user_agent, mfa_result
FROM logins
WHERE mfa_result IN ('sms_bypassed','password_reset')
  AND device_id NOT IN (SELECT entity FROM flagged_entities WHERE entity_type = 'device')
  AND ip_address NOT IN (SELECT entity FROM flagged_entities WHERE entity_type = 'ip');
