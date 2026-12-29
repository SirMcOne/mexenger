-- Destino de los avisos de este dispositivo. Sin fila, no hay avisos.
CREATE TABLE push_config (
    singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),
    kind       TEXT NOT NULL CHECK (kind IN ('none','gateway','unifiedpush')),
    url        TEXT NOT NULL,
    token      TEXT NOT NULL,             -- Token FCM; vacío en UnifiedPush
    version    INTEGER NOT NULL           -- Aumenta en cada cambio
) STRICT;

-- Versión que el relay ya conoce, y cuándo renovarla o reintentarla
ALTER TABLE own_mailboxes ADD COLUMN push_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE own_mailboxes ADD COLUMN push_renew_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE own_mailboxes ADD COLUMN push_ok INTEGER NOT NULL DEFAULT 0;
