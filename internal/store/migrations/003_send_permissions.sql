CREATE TABLE send_permissions (
    scope  TEXT NOT NULL,
    sender TEXT NOT NULL,
    PRIMARY KEY (scope, sender)
);
