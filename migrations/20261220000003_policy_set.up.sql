ALTER TABLE authz_policy_state
    ADD COLUMN policy_set JSONB NOT NULL DEFAULT '{"resources":[],"policies":[]}'::jsonb,
    ADD CONSTRAINT authz_policy_set_shape CHECK (
        jsonb_typeof(policy_set) = 'object'
        AND policy_set ?& ARRAY['resources', 'policies']
        AND jsonb_typeof(policy_set->'resources') = 'array'
        AND jsonb_typeof(policy_set->'policies') = 'array'
    );
