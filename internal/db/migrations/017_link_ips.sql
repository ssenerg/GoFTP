-- Links may work only from some IP addresses or ranges; none for anywhere.
ALTER TABLE shares ADD COLUMN allowed_ips CIDR[] NOT NULL DEFAULT '{}';
