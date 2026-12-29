-- Composite index supporting ordered keyset pagination on GET /v1/upstreams
-- without a temporary B-tree sort.
CREATE INDEX IF NOT EXISTS idx_upstream_proxies_order
    ON upstream_proxies (source, country_code, display_name, id);
