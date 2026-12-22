-- People who sign in through an identity provider. They have no password here.
-- Their groups are what the provider said at their last sign-in, in lowercase.
ALTER TABLE users
    ADD COLUMN sso_subject text UNIQUE,
    ADD COLUMN sso_groups text[] NOT NULL DEFAULT '{}',
    ADD COLUMN sso_signed_in_at timestamptz;

ALTER TABLE teams ADD COLUMN sso_group text;

CREATE TABLE role_groups (
    role       text NOT NULL CHECK (role IN ('member', 'operator', 'admin')),
    group_name text NOT NULL,
    PRIMARY KEY (role, group_name)
);

-- What each user may really do: what they were given here, plus what their
-- groups give them. Changing which group gives what works at once.
CREATE VIEW user_access AS
SELECT u.id AS user_id, t.teams, r.role
FROM users u
CROSS JOIN LATERAL (
    SELECT ARRAY(
        SELECT team_id FROM team_members WHERE user_id = u.id
        UNION
        SELECT id FROM teams WHERE lower(sso_group) = ANY (u.sso_groups)
    ) AS teams
) t
CROSS JOIN LATERAL (
    SELECT x.role
    FROM (VALUES ('viewer', 1), ('member', 2), ('operator', 3), ('admin', 4)) x (role, rank)
    WHERE x.role = u.role
       OR EXISTS (SELECT 1 FROM role_groups g WHERE g.role = x.role AND lower(g.group_name) = ANY (u.sso_groups))
       -- Being on a team is only useful to someone who can act for it.
       OR x.role = 'member' AND u.sso_subject IS NOT NULL AND cardinality(t.teams) > 0
    ORDER BY x.rank DESC LIMIT 1
) r;
