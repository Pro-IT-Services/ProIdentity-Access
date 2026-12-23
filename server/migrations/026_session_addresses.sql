-- No two sessions may have the same address of a server: the firewall knows a
-- person only by that address.
--
-- Older versions could hand out an address twice, and such rows would stop the
-- index from being made and with it the server from starting. So the sessions go
-- first. None of them survives a start anyway (the server ends them right after
-- this), and the connection history gets the same entry it would get then.
START TRANSACTION;
-- The collation is named because the two tables' own ones can differ on a
-- database that was upgraded.
INSERT INTO vpn_connection_events (
    id, event_type, reason, user_id, username, email,
    session_id, server_id, server_name, assigned_ip,
    source_ip, device_id, device_name, user_agent
)
SELECT UUID(), 'disconnected', 'shutdown', s.user_id, u.username, u.email,
       s.id, s.server_id, ws.name, s.assigned_ip,
       s.source_ip, s.device_id, s.device_name, s.user_agent
FROM sessions s
LEFT JOIN users u ON u.id = s.user_id
LEFT JOIN wg_servers ws ON ws.id = s.server_id COLLATE utf8mb4_bin;
DELETE FROM sessions;
COMMIT;

CREATE UNIQUE INDEX IF NOT EXISTS uq_sessions_server_ip ON sessions (server_id, assigned_ip);
