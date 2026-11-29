CREATE TABLE IF NOT EXISTS violation_documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  submission_id TEXT NOT NULL,
  uploaded_by INTEGER NOT NULL REFERENCES users(id),
  file_key TEXT NOT NULL,
  content_type TEXT NOT NULL,
  original_name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'На проверке',
  reviewed_by INTEGER REFERENCES users(id),
  reviewed_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_violation_documents_submission ON violation_documents(submission_id);
CREATE INDEX IF NOT EXISTS idx_violation_documents_uploader ON violation_documents(uploaded_by, created_at);
