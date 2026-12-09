CREATE OR REPLACE TABLE flagged_entities AS
SELECT *,
  ROUND(failures * 1.0 / logins, 2) AS fail_rate,
  CASE WHEN failures * 1.0 / logins >= 0.5 THEN 'loud' ELSE 'quiet' END AS ring_type
FROM shared_entities
WHERE mfa_flags > 0 OR failures * 1.0 / logins >= 0.5;
