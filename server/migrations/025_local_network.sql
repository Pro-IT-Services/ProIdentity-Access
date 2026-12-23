-- "Disable VPN on local network": how the apps tell that a person is already
-- on a VPN server's own network (the office), where the VPN isn't needed.
-- Kept apart from wg_servers, which many queries read with SELECT *.
CREATE TABLE IF NOT EXISTS server_local_network (
    server_id   CHAR(36)     NOT NULL PRIMARY KEY,
    enabled     TINYINT(1)   NOT NULL DEFAULT 0,
    -- JSON lists: the office's public addresses (IPs or CIDRs) as this server
    -- sees them, and the subnets a device on the office network has an address in.
    public_ips  TEXT         NULL,
    subnets     TEXT         NULL,
    -- An address to reach on the office network: "ip" (ping) or "ip:port" (TCP).
    probe       VARCHAR(64)  NOT NULL DEFAULT '',
    updated_at  TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (server_id) REFERENCES wg_servers(id) ON DELETE CASCADE
) DEFAULT CHARSET=utf8mb4;
