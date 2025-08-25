"""
Database layer for the training data platform.

This module encapsulates all interactions with the underlying SQLite
database. It exposes a set of high‑level functions for managing
users, categories, submission periods, submissions, training data
and edits. Passwords are securely hashed using PBKDF2.

All connections enforce foreign key constraints and return rows as
dictionaries for convenient access.
"""

from __future__ import annotations

import os
import sqlite3
import datetime as _datetime
import hashlib
import secrets
from typing import Any, Callable, Dict, Iterable, List, Optional

# Default location of the SQLite database. Applications may
# override this by passing a different path into connect_db.
DEFAULT_DB_PATH = os.environ.get('TRAINING_DB_PATH', 'database.db')


def connect_db(path: str = DEFAULT_DB_PATH) -> sqlite3.Connection:
    """Create a new connection to the SQLite database.

    Connections returned by this function enable foreign key
    enforcement and row_factory is set to return sqlite3.Row objects.

    Args:
        path: Path to the SQLite database file.

    Returns:
        An sqlite3.Connection object.
    """
    conn = sqlite3.connect(path, detect_types=sqlite3.PARSE_DECLTYPES | sqlite3.PARSE_COLNAMES)
    conn.row_factory = sqlite3.Row
    # Ensure foreign keys are enforced on every connection
    conn.execute('PRAGMA foreign_keys = ON')
    return conn


def initialize_db(path: str = DEFAULT_DB_PATH, sql_file: str = 'init.sql') -> None:
    """Initialize the database schema by executing the SQL script.

    If the target database file does not exist it will be created. The
    SQL script should contain the schema definitions for tables,
    indices and views. This function is idempotent; running it
    multiple times will not produce an error.

    Args:
        path: Path to the SQLite database file.
        sql_file: Path to the SQL file containing schema definitions.
    """
    # Ensure the directory exists
    db_dir = os.path.dirname(os.path.abspath(path))
    os.makedirs(db_dir, exist_ok=True)
    with connect_db(path) as conn:
        with open(sql_file, 'r', encoding='utf-8') as f:
            conn.executescript(f.read())


def _hash_password(password: str, salt: Optional[str] = None) -> str:
    """Generate a salted PBKDF2 hash for the given password.

    Args:
        password: The plain text password to hash.
        salt: Optional salt; if omitted a new random salt is generated.

    Returns:
        A string containing the salt and hash separated by a '$'.
    """
    if salt is None:
        salt = secrets.token_hex(16)
    # Derive a 32‑byte key using PBKDF2 with 100k iterations
    dk = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 100_000)
    return f'{salt}${dk.hex()}'


def _verify_password(stored_hash: str, password: str) -> bool:
    """Verify a password against a stored salt$hash string.

    Args:
        stored_hash: The stored hash in the format 'salt$hash'.
        password: The plain text password to verify.

    Returns:
        True if the password matches, False otherwise.
    """
    try:
        salt, hash_hex = stored_hash.split('$', 1)
    except ValueError:
        # Malformed stored hash
        return False
    test_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 100_000).hex()
    return secrets.compare_digest(test_hash, hash_hex)


def create_user(username: str, password: str, is_admin: bool = False, path: str = DEFAULT_DB_PATH) -> int:
    """Create a new user with the given credentials.

    Args:
        username: Desired unique username.
        password: Plain text password.
        is_admin: Whether this user has administrative privileges.
        path: Database file path.

    Returns:
        The new user's ID.

    Raises:
        sqlite3.IntegrityError: If the username already exists.
    """
    password_hash = _hash_password(password)
    with connect_db(path) as conn:
        cur = conn.execute(
            'INSERT INTO users (username, password_hash, is_admin) VALUES (?, ?, ?)',
            (username, password_hash, int(is_admin))
        )
        return cur.lastrowid


def get_user_by_username(username: str, path: str = DEFAULT_DB_PATH) -> Optional[sqlite3.Row]:
    """Retrieve a user record by username.

    Args:
        username: The username to look up.
        path: Database file path.

    Returns:
        A Row object if found, otherwise None.
    """
    with connect_db(path) as conn:
        cur = conn.execute('SELECT * FROM users WHERE username = ?', (username,))
        return cur.fetchone()


def authenticate_user(username: str, password: str, path: str = DEFAULT_DB_PATH) -> Optional[sqlite3.Row]:
    """Authenticate a user by username and password.

    Args:
        username: The username to authenticate.
        password: The plain text password.
        path: Database file path.

    Returns:
        The user record if authentication succeeds, otherwise None.
    """
    user = get_user_by_username(username, path)
    if user and _verify_password(user['password_hash'], password):
        return user
    return None


def create_category(name: str, description: Optional[str] = None, path: str = DEFAULT_DB_PATH) -> int:
    """Create a new category.

    Args:
        name: Name of the category (must be unique).
        description: Optional description.
        path: Database file path.

    Returns:
        The ID of the newly created category.
    """
    with connect_db(path) as conn:
        cur = conn.execute(
            'INSERT INTO categories (name, description) VALUES (?, ?)',
            (name, description)
        )
        return cur.lastrowid


def list_categories(path: str = DEFAULT_DB_PATH) -> List[sqlite3.Row]:
    """Retrieve all categories.

    Args:
        path: Database file path.

    Returns:
        A list of Row objects representing categories.
    """
    with connect_db(path) as conn:
        cur = conn.execute('SELECT * FROM categories ORDER BY category_id')
        return cur.fetchall()


def get_category(category_id: int, path: str = DEFAULT_DB_PATH) -> Optional[sqlite3.Row]:
    """Retrieve a category by its ID.

    Args:
        category_id: The category ID.
        path: Database file path.

    Returns:
        The category Row or None if not found.
    """
    with connect_db(path) as conn:
        cur = conn.execute('SELECT * FROM categories WHERE category_id = ?', (category_id,))
        return cur.fetchone()


def create_submission_period(category_id: int, start_time: _datetime.datetime, end_time: _datetime.datetime, path: str = DEFAULT_DB_PATH) -> int:
    """Create a new submission period for a category.

    Args:
        category_id: The category the period belongs to.
        start_time: When the submission window opens (UTC or naive).
        end_time: When the submission window closes (UTC or naive).
        path: Database file path.

    Returns:
        The ID of the new submission period.

    Raises:
        ValueError: If start_time >= end_time.
    """
    if start_time >= end_time:
        raise ValueError('start_time must be before end_time')
    with connect_db(path) as conn:
        cur = conn.execute(
            'INSERT INTO submission_periods (category_id, start_time, end_time) VALUES (?, ?, ?)',
            (category_id, start_time.isoformat(sep=' ', timespec='seconds'), end_time.isoformat(sep=' ', timespec='seconds'))
        )
        return cur.lastrowid


def list_submission_periods(category_id: Optional[int] = None, path: str = DEFAULT_DB_PATH) -> List[sqlite3.Row]:
    """Return all submission periods, optionally filtered by category.

    Args:
        category_id: If provided, only return periods for this category.
        path: Database file path.

    Returns:
        A list of Row objects.
    """
    query = 'SELECT * FROM submission_periods'
    params: List[Any] = []
    if category_id is not None:
        query += ' WHERE category_id = ?'
        params.append(category_id)
    query += ' ORDER BY start_time'
    with connect_db(path) as conn:
        cur = conn.execute(query, params)
        return cur.fetchall()


def get_submission_period(period_id: int, path: str = DEFAULT_DB_PATH) -> Optional[sqlite3.Row]:
    """Retrieve a submission period by ID.

    Args:
        period_id: The period ID.
        path: Database file path.

    Returns:
        The period Row or None if not found.
    """
    with connect_db(path) as conn:
        cur = conn.execute('SELECT * FROM submission_periods WHERE period_id = ?', (period_id,))
        return cur.fetchone()


def _is_period_open(period_row: sqlite3.Row, now: Optional[_datetime.datetime] = None) -> bool:
    """Return True if the given period is currently open.

    A period is open if now lies between start_time and end_time,
    inclusive of start_time and exclusive of end_time. If now is
    omitted the current UTC time is used.

    Args:
        period_row: Row with start_time and end_time.
        now: Optional override for the current time.

    Returns:
        True if period open, False otherwise.
    """
    if not period_row:
        return False
    if now is None:
        now = _datetime.datetime.utcnow()
    start = _datetime.datetime.fromisoformat(period_row['start_time'])
    end = _datetime.datetime.fromisoformat(period_row['end_time'])
    return start <= now < end


def _check_user_has_not_submitted(user_id: int, period_id: int, conn: sqlite3.Connection) -> bool:
    """Return True if the user has not yet submitted in the period.

    Args:
        user_id: The user ID.
        period_id: The period ID.
        conn: Open database connection.

    Returns:
        True if no submission exists, False if a submission already exists.
    """
    cur = conn.execute('SELECT 1 FROM submissions WHERE user_id = ? AND period_id = ?', (user_id, period_id))
    return cur.fetchone() is None


def _default_llm_process(content: str) -> List[Dict[str, str]]:
    """Fallback LLM processing stub.

    This stub returns a single training data triple derived from the
    supplied content. In a production system this function should be
    replaced with a call to a language model that returns a list of
    triples, each containing system, user and assistant prompts.

    Args:
        content: The raw submission text.

    Returns:
        A list of dictionaries with keys 'system', 'user', 'assistant'.
    """
    # Provide a basic triple; the system and assistant fields can be
    # customised as needed. For now we use a generic system prompt and
    # echo the content back in the user field.
    return [
        {
            'system': 'You are a helpful assistant.',
            'user': content,
            'assistant': ''
        }
    ]


def create_submission(user_id: int, period_id: int, content: str, path: str = DEFAULT_DB_PATH,
                      llm_process: Optional[Callable[[str], List[Dict[str, str]]]] = None) -> int:
    """Create a new submission and its associated training data.

    This function verifies that the submission period exists and is
    currently open, and that the user has not already submitted in
    this period. It then inserts a new submission record and runs
    `llm_process` on the content to extract training data triples. Each
    triple is stored in the training_data table.

    Args:
        user_id: The ID of the submitting user.
        period_id: The submission period ID.
        content: The raw submission content to process.
        path: Database file path.
        llm_process: Optional function to convert content into a list
            of dicts with keys 'system', 'user', 'assistant'. If
            omitted a default stub is used.

    Returns:
        The new submission's ID.

    Raises:
        ValueError: If the period is not open or the user has already
            submitted.
    """
    if llm_process is None:
        llm_process = _default_llm_process
    with connect_db(path) as conn:
        period_row = conn.execute('SELECT * FROM submission_periods WHERE period_id = ?', (period_id,)).fetchone()
        if not period_row:
            raise ValueError('Submission period does not exist')
        if not _is_period_open(period_row):
            raise ValueError('Submission period is not open')
        if not _check_user_has_not_submitted(user_id, period_id, conn):
            raise ValueError('User has already submitted in this period')
        # Insert submission record
        cur = conn.execute(
            'INSERT INTO submissions (user_id, period_id) VALUES (?, ?)',
            (user_id, period_id)
        )
        submission_id = cur.lastrowid
        # Process content to obtain training data triples
        triples = llm_process(content)
        # Insert each triple
        for triple in triples:
            conn.execute(
                'INSERT INTO training_data (submission_id, system_prompt, user_prompt, assistant_prompt) VALUES (?, ?, ?, ?)',
                (
                    submission_id,
                    triple.get('system'),
                    triple.get('user'),
                    triple.get('assistant')
                )
            )
        return submission_id


def get_training_data_by_submission(submission_id: int, path: str = DEFAULT_DB_PATH,
                                    as_of: Optional[_datetime.datetime] = None) -> List[Dict[str, Any]]:
    """Retrieve training data for a submission.

    Args:
        submission_id: The submission ID.
        path: Database file path.
        as_of: If provided, reconstruct values as they were at the
            specified time (in UTC). If omitted, return current values.

    Returns:
        A list of dictionaries with keys: data_id, system, user,
        assistant.
    """
    with connect_db(path) as conn:
        if as_of is None:
            # Use the current view
            cur = conn.execute(
                'SELECT data_id, system_prompt, user_prompt, assistant_prompt FROM training_data_current WHERE submission_id = ?',
                (submission_id,)
            )
            rows = cur.fetchall()
            return [
                {
                    'data_id': row['data_id'],
                    'system': row['system_prompt'],
                    'user': row['user_prompt'],
                    'assistant': row['assistant_prompt']
                }
                for row in rows
            ]
        # Reconstruct as of the given timestamp
        # Accept naive or aware datetimes; treat naive as UTC
        if as_of.tzinfo is not None:
            as_of_str = as_of.astimezone(_datetime.timezone.utc).replace(tzinfo=None).isoformat(sep=' ', timespec='seconds')
        else:
            as_of_str = as_of.isoformat(sep=' ', timespec='seconds')
        # Fetch base records
        base_rows = conn.execute(
            'SELECT data_id, system_prompt, user_prompt, assistant_prompt FROM training_data WHERE submission_id = ?',
            (submission_id,)
        ).fetchall()
        results: List[Dict[str, Any]] = []
        for base in base_rows:
            # For each field select the most recent edit prior to as_of
            system = conn.execute(
                'SELECT new_value FROM training_data_edits WHERE data_id = ? AND field = ? AND edited_at <= ? ORDER BY edited_at DESC LIMIT 1',
                (base['data_id'], 'system', as_of_str)
            ).fetchone()
            user_val = conn.execute(
                'SELECT new_value FROM training_data_edits WHERE data_id = ? AND field = ? AND edited_at <= ? ORDER BY edited_at DESC LIMIT 1',
                (base['data_id'], 'user', as_of_str)
            ).fetchone()
            assistant = conn.execute(
                'SELECT new_value FROM training_data_edits WHERE data_id = ? AND field = ? AND edited_at <= ? ORDER BY edited_at DESC LIMIT 1',
                (base['data_id'], 'assistant', as_of_str)
            ).fetchone()
            results.append({
                'data_id': base['data_id'],
                'system': system['new_value'] if system else base['system_prompt'],
                'user': user_val['new_value'] if user_val else base['user_prompt'],
                'assistant': assistant['new_value'] if assistant else base['assistant_prompt']
            })
        return results


def get_training_data_jsonl(category_id: int, period_id: int, path: str = DEFAULT_DB_PATH,
                            as_of: Optional[_datetime.datetime] = None) -> List[str]:
    """Export training data in JSONL format for a category and period.

    This function gathers all submissions in the specified category
    and period and produces one JSON object per submission. When
    as_of is None the current values are used; otherwise values are
    reconstructed as they were at the provided timestamp.

    Args:
        category_id: The category identifier.
        period_id: The submission period identifier.
        path: Database file path.
        as_of: Optional timestamp to reconstruct historical data.

    Returns:
        A list of JSON strings, one per submission.
    """
    import json
    results: List[str] = []
    with connect_db(path) as conn:
        if as_of is None:
            # Use the view to assemble JSON already aggregated by the DB
            cur = conn.execute(
                'SELECT jsonl_entry FROM category_period_training_jsonl_current WHERE category_id = ? AND period_id = ?',
                (category_id, period_id)
            )
            return [row['jsonl_entry'] for row in cur.fetchall()]
        # Reconstruct as of
        if as_of.tzinfo is not None:
            as_of_dt = as_of.astimezone(_datetime.timezone.utc).replace(tzinfo=None)
        else:
            as_of_dt = as_of
        # Get all submissions for the category and period
        submissions = conn.execute(
            'SELECT s.submission_id, s.submitted_at, u.user_id, u.username, c.category_id, c.name AS category_name, sp.start_time, sp.end_time
             FROM submissions s
             JOIN users u ON s.user_id = u.user_id
             JOIN submission_periods sp ON s.period_id = sp.period_id
             JOIN categories c ON sp.category_id = c.category_id
             WHERE sp.category_id = ? AND sp.period_id = ?',
            (category_id, period_id)
        ).fetchall()
        for sub in submissions:
            data_rows = get_training_data_by_submission(sub['submission_id'], path=path, as_of=as_of_dt)
            entry = {
                'category_id': sub['category_id'],
                'category_name': sub['category_name'],
                'period_id': period_id,
                'start_time': sub['start_time'],
                'end_time': sub['end_time'],
                'user_id': sub['user_id'],
                'username': sub['username'],
                'submission_id': sub['submission_id'],
                'submitted_at': sub['submitted_at'],
                'training_data': [
                    {
                        'system': row['system'],
                        'user': row['user'],
                        'assistant': row['assistant']
                    }
                    for row in data_rows
                ]
            }
            results.append(json.dumps(entry))
        return results


def edit_training_data(data_id: int, field: str, new_value: str, editor_id: int, path: str = DEFAULT_DB_PATH) -> int:
    """Record a manual edit to a training data row.

    Args:
        data_id: The ID of the training data row to edit.
        field: Which field to edit ('system', 'user' or 'assistant').
        new_value: The new text to set.
        editor_id: ID of the user making the edit.
        path: Database file path.

    Returns:
        The ID of the new edit record.

    Raises:
        ValueError: If the field is invalid or the training data row
            does not exist.
    """
    if field not in ('system', 'user', 'assistant'):
        raise ValueError('Invalid field for edit')
    with connect_db(path) as conn:
        base = conn.execute('SELECT * FROM training_data WHERE data_id = ?', (data_id,)).fetchone()
        if not base:
            raise ValueError('Training data row does not exist')
        # Determine current value (old_value) from the view
        curr = conn.execute(
            'SELECT {}_prompt AS value FROM training_data_current WHERE data_id = ?'.format(field),
            (data_id,)
        ).fetchone()
        old_value = curr['value'] if curr else None
        cur = conn.execute(
            'INSERT INTO training_data_edits (data_id, editor_id, field, old_value, new_value) VALUES (?, ?, ?, ?, ?)',
            (data_id, editor_id, field, old_value, new_value)
        )
        return cur.lastrowid


def get_training_data_edit_history(data_id: int, path: str = DEFAULT_DB_PATH) -> List[sqlite3.Row]:
    """Get the edit history for a training data row.

    Args:
        data_id: The training data row ID.
        path: Database file path.

    Returns:
        A list of Row objects from the training_data_edit_history view.
    """
    with connect_db(path) as conn:
        cur = conn.execute('SELECT * FROM training_data_edit_history WHERE data_id = ?', (data_id,))
        return cur.fetchall()


def list_submissions_by_user(user_id: int, path: str = DEFAULT_DB_PATH) -> List[sqlite3.Row]:
    """List all submissions made by a user.

    Args:
        user_id: The user ID.
        path: Database file path.

    Returns:
        A list of submission rows.
    """
    with connect_db(path) as conn:
        cur = conn.execute('SELECT * FROM submissions WHERE user_id = ? ORDER BY submitted_at', (user_id,))
        return cur.fetchall()


def list_submissions_by_period(period_id: int, path: str = DEFAULT_DB_PATH) -> List[sqlite3.Row]:
    """List all submissions for a given period.

    Args:
        period_id: The period ID.
        path: Database file path.

    Returns:
        A list of submission rows.
    """
    with connect_db(path) as conn:
        cur = conn.execute('SELECT * FROM submissions WHERE period_id = ? ORDER BY submitted_at', (period_id,))
        return cur.fetchall()