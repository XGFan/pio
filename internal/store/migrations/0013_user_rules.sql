-- Per-user domain rules.
--
-- A local user keeps its single upstream mapping (local_users.upstream_proxy_id)
-- as the DEFAULT route, and may add rules that send matching target domains to
-- a different upstream. A rule's domain matches itself and every subdomain;
-- when several rules match, the longest domain wins, so rules have no order.
--
-- upstream_proxy_id is SET NULL when its upstream disappears (same as
-- local_users): the rule stays visible as broken and connections that match it
-- are refused rather than silently falling back to the default route's exit.
CREATE TABLE user_rules (
    username           TEXT NOT NULL,
    domain             TEXT NOT NULL,
    upstream_proxy_id  TEXT,
    PRIMARY KEY (username, domain),
    FOREIGN KEY (username) REFERENCES local_users(username) ON DELETE CASCADE ON UPDATE CASCADE,
    FOREIGN KEY (upstream_proxy_id) REFERENCES upstream_proxies(id) ON DELETE SET NULL
);
CREATE INDEX idx_user_rules_upstream ON user_rules(upstream_proxy_id);
