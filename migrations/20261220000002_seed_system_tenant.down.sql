-- Rollback Milestone 3 system tenant seed
DELETE FROM authz_tenants WHERE id = 'system';
