# SQLite initialization script for the training data platform

-- Enable foreign key constraint enforcement
PRAGMA foreign_keys = ON;

-- Users table stores credentials and roles. Passwords are salted and
-- hashed, never stored in plain text. The is_admin flag indicates
-- administrative privilege.
CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    is_admin INTEGER NOT NULL DEFAULT 0
);

-- Categories group submissions into topical areas. Category names
-- must be unique to prevent ambiguity.
CREATE TABLE IF NOT EXISTS categories (
    category_id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    description TEXT
);

-- Submission periods define the windows during which a category
-- accepts submissions. A period belongs to a single category and
-- spans from start_time to end_time. Applications should ensure
-- periods do not overlap within a category, but this constraint
-- is not enforced in the schema.
CREATE TABLE IF NOT EXISTS submission_periods (
    period_id INTEGER PRIMARY KEY AUTOINCREMENT,
    category_id INTEGER NOT NULL,
    start_time DATETIME NOT NULL,
    end_time DATETIME NOT NULL,
    FOREIGN KEY (category_id) REFERENCES categories(category_id)
);

-- Submissions link a user to a submission period. Each user may
-- submit only once per period. The submitted_at timestamp records
-- when the submission occurred. The unique constraint enforces
-- the single submission rule per (user, period).
CREATE TABLE IF NOT EXISTS submissions (
    submission_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    period_id INTEGER NOT NULL,
    submitted_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(user_id, period_id),
    FOREIGN KEY (user_id) REFERENCES users(user_id),
    FOREIGN KEY (period_id) REFERENCES submission_periods(period_id)
);

-- Training data rows contain the system, user and assistant prompts
-- extracted from a submission. Once inserted these rows are
-- immutable; any modifications are recorded in the
-- training_data_edits table.
CREATE TABLE IF NOT EXISTS training_data (
    data_id INTEGER PRIMARY KEY AUTOINCREMENT,
    submission_id INTEGER NOT NULL,
    system_prompt TEXT,
    user_prompt TEXT,
    assistant_prompt TEXT,
    FOREIGN KEY (submission_id) REFERENCES submissions(submission_id)
);

-- Edits capture manual updates to training data. Each edit refers
-- back to the original data row and notes the editor, the field
-- modified (system, user or assistant), the previous value and the
-- new value. Multiple edits per field accumulate over time; the
-- latest edit wins when reconstructing current values.
CREATE TABLE IF NOT EXISTS training_data_edits (
    edit_id INTEGER PRIMARY KEY AUTOINCREMENT,
    data_id INTEGER NOT NULL,
    editor_id INTEGER NOT NULL,
    edited_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    field TEXT NOT NULL CHECK(field IN ('system','user','assistant')),
    old_value TEXT,
    new_value TEXT,
    FOREIGN KEY (data_id) REFERENCES training_data(data_id),
    FOREIGN KEY (editor_id) REFERENCES users(user_id)
);

-- Indexes to speed up common lookups
CREATE INDEX IF NOT EXISTS idx_submissions_user ON submissions(user_id);
CREATE INDEX IF NOT EXISTS idx_submissions_period ON submissions(period_id);
CREATE INDEX IF NOT EXISTS idx_training_submission ON training_data(submission_id);
CREATE INDEX IF NOT EXISTS idx_periods_category ON submission_periods(category_id);
CREATE INDEX IF NOT EXISTS idx_edits_data ON training_data_edits(data_id);
CREATE INDEX IF NOT EXISTS idx_edits_editor ON training_data_edits(editor_id);

-- View exposing the current value of each field on a training data
-- row. For each field, the most recent edit's new_value is chosen
-- when present, otherwise the original value is used.
CREATE VIEW IF NOT EXISTS training_data_current AS
SELECT
    td.data_id,
    td.submission_id,
    COALESCE(
        (SELECT e.new_value FROM training_data_edits e
         WHERE e.data_id = td.data_id AND e.field = 'system'
         ORDER BY e.edited_at DESC LIMIT 1),
        td.system_prompt
    ) AS system_prompt,
    COALESCE(
        (SELECT e.new_value FROM training_data_edits e
         WHERE e.data_id = td.data_id AND e.field = 'user'
         ORDER BY e.edited_at DESC LIMIT 1),
        td.user_prompt
    ) AS user_prompt,
    COALESCE(
        (SELECT e.new_value FROM training_data_edits e
         WHERE e.data_id = td.data_id AND e.field = 'assistant'
         ORDER BY e.edited_at DESC LIMIT 1),
        td.assistant_prompt
    ) AS assistant_prompt
FROM training_data td;

-- View listing each edit along with the editor's username for audit
-- purposes. Orders edits chronologically per data row.
CREATE VIEW IF NOT EXISTS training_data_edit_history AS
SELECT
    td.data_id,
    td.submission_id,
    u.username AS editor,
    e.field,
    e.old_value,
    e.new_value,
    e.edited_at
FROM training_data_edits e
JOIN training_data td ON e.data_id = td.data_id
JOIN users u ON e.editor_id = u.user_id
ORDER BY td.data_id, e.edited_at;

-- View assembling JSONL objects that represent submissions with their
-- current training data. The JSON object contains metadata for the
-- category, period and user along with an array of triples.
CREATE VIEW IF NOT EXISTS category_period_training_jsonl_current AS
SELECT
    json_object(
        'category_id', c.category_id,
        'category_name', c.name,
        'period_id', sp.period_id,
        'start_time', sp.start_time,
        'end_time', sp.end_time,
        'user_id', u.user_id,
        'username', u.username,
        'submission_id', s.submission_id,
        'submitted_at', s.submitted_at,
        'training_data', json_group_array(
            json_object(
                'system', td.system_prompt,
                'user', td.user_prompt,
                'assistant', td.assistant_prompt
            )
        )
    ) AS jsonl_entry
FROM submissions s
JOIN users u ON s.user_id = u.user_id
JOIN submission_periods sp ON s.period_id = sp.period_id
JOIN categories c ON sp.category_id = c.category_id
LEFT JOIN training_data_current td ON td.submission_id = s.submission_id
GROUP BY s.submission_id;