-- Read-only upgrade check. Bind one tenant ID as $1.
-- Bucket 11 means "beyond the legacy limit". UNION deduplicates diamonds
-- and bounds the number of distinct states even in the presence of cycles.
WITH RECURSIVE reachable (tenant_id, subject_id, role_id, depth) AS (
    SELECT tenant_id, subject_id, role_id, 1
    FROM authz_subject_roles
    WHERE tenant_id = $1
      AND (valid_from IS NULL OR valid_from <= now())
      AND (expires_at IS NULL OR now() < expires_at)
    UNION
    SELECT r.tenant_id, r.subject_id, i.child_role_id, least(11, r.depth + 1)
    FROM reachable r
    JOIN authz_role_inclusions i
      ON i.tenant_id = r.tenant_id AND i.parent_role_id = r.role_id
)
SELECT r.tenant_id, r.subject_id, a.code AS role_code
FROM reachable r
JOIN authz_roles a ON a.tenant_id = r.tenant_id AND a.id = r.role_id
GROUP BY r.tenant_id, r.subject_id, a.code
HAVING min(r.depth) = 11
ORDER BY r.subject_id, a.code;
