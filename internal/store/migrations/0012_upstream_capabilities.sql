-- Per-upstream SOCKS5 command capabilities.
--
-- The local listener accepts SOCKS5 BIND and UDP ASSOCIATE nominally; whether a
-- given connection may use them depends on the upstream it routes to. These two
-- flags record what an upstream actually supports. Only manual socks5 rows may
-- set them (the API enforces it); webshare rows always keep the default 0. The
-- built-in "default" upstream's capabilities are decided in code, not here.
ALTER TABLE upstream_proxies ADD COLUMN udp_supported  INTEGER NOT NULL DEFAULT 0;
ALTER TABLE upstream_proxies ADD COLUMN bind_supported INTEGER NOT NULL DEFAULT 0;
