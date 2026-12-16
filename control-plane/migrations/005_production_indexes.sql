CREATE INDEX IF NOT EXISTS host_certificates_active
  ON host_certificates(tenant_id, host_id)
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS restores_expirable
  ON restores(tenant_id, expires_at, id)
  WHERE status IN ('pending', 'approved');

CREATE INDEX IF NOT EXISTS login_flows_expiry
  ON login_flows(expires_at);

CREATE INDEX IF NOT EXISTS login_attempts_window
  ON login_attempts(window_start);

CREATE INDEX IF NOT EXISTS memberships_user
  ON memberships(user_id);

CREATE INDEX IF NOT EXISTS audit_alert_ack
  ON audit(tenant_id, resource_id, created_at DESC)
  WHERE action = 'alert.acknowledged';

INSERT INTO schema_migrations VALUES(5) ON CONFLICT DO NOTHING;
