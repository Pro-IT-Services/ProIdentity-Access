-- Dashboards shown in the apps: tiles (links, launchers), headings and notes,
-- assigned to people directly or through their roles. Tiles can also belong to
-- a resource or a bundle: people who reach it see them in their dashboard.

CREATE TABLE IF NOT EXISTS dashboards (
    id                  CHAR(36)     PRIMARY KEY,
    name                VARCHAR(120) NOT NULL,
    description         TEXT         NULL,
    show_resource_items TINYINT(1)   NOT NULL DEFAULT 1,
    sort_order          INT          NOT NULL DEFAULT 0,
    created_at          DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at          DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS dashboard_users (
    dashboard_id CHAR(36) NOT NULL,
    user_id      CHAR(36) NOT NULL,
    PRIMARY KEY (dashboard_id, user_id),
    INDEX idx_du_user (user_id),
    FOREIGN KEY (dashboard_id) REFERENCES dashboards(id) ON DELETE CASCADE,
    FOREIGN KEY (user_id)      REFERENCES users(id)      ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS dashboard_groups (
    dashboard_id CHAR(36) NOT NULL,
    group_id     CHAR(36) NOT NULL,
    PRIMARY KEY (dashboard_id, group_id),
    INDEX idx_dg_group (group_id),
    FOREIGN KEY (dashboard_id) REFERENCES dashboards(id) ON DELETE CASCADE,
    FOREIGN KEY (group_id)     REFERENCES `groups`(id)   ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Images for tiles, re-encoded by the server (PNG or JPEG, small).
CREATE TABLE IF NOT EXISTS dashboard_images (
    id           CHAR(36)     PRIMARY KEY,
    content_type VARCHAR(32)  NOT NULL,
    data         MEDIUMBLOB   NOT NULL,
    created_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- owner_type: dashboard, resource or bundle (resource_groups). Rows of a
-- deleted owner are removed by the server.
CREATE TABLE IF NOT EXISTS dashboard_items (
    id          CHAR(36)      PRIMARY KEY,
    owner_type  VARCHAR(16)   NOT NULL,
    owner_id    CHAR(36)      NOT NULL,
    kind        VARCHAR(16)   NOT NULL,
    title       VARCHAR(120)  NOT NULL DEFAULT '',
    description TEXT          NULL,
    url         VARCHAR(2048) NOT NULL DEFAULT '',
    icon        VARCHAR(40)   NOT NULL DEFAULT '',
    image_id    CHAR(36)      NULL,
    color       VARCHAR(16)   NOT NULL DEFAULT '',
    needs_vpn   TINYINT(1)    NOT NULL DEFAULT 0,
    server_id   CHAR(36)      NULL,
    sort_order  INT           NOT NULL DEFAULT 0,
    created_at  DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_di_owner (owner_type, owner_id, sort_order),
    FOREIGN KEY (image_id) REFERENCES dashboard_images(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
