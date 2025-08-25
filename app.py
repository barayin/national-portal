"""
Flask web interface for the training data platform.

This application exposes RESTful endpoints for user management,
category and submission period administration, content submission,
training data retrieval, editing and export. Authentication is
handled via session cookies. Administrative actions require the
authenticated user to possess admin privileges.

To run the application:

    export FLASK_APP=app.py
    flask run

or directly execute this file. Ensure that the `init.sql` schema has
been initialized by calling `db.initialize_db()` before handling
requests. A secret key is generated if none is provided via
environment variables.
"""

from __future__ import annotations

import os
import json
import secrets
from datetime import datetime
from typing import Dict, Any, List, Optional

from flask import Flask, request, jsonify, session, abort

import db


def create_app(database_path: str = db.DEFAULT_DB_PATH) -> Flask:
    """Factory to create and configure the Flask application.

    Args:
        database_path: Override the default SQLite file if desired.

    Returns:
        A configured Flask application.
    """
    app = Flask(__name__)
    # Configure secret key for session management
    app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY', secrets.token_hex(16))
    # Persist the database path in app config for use in handlers
    app.config['DATABASE'] = database_path

    # Initialize the database schema on first request
    @app.before_first_request
    def _initialize_db() -> None:
        db.initialize_db(path=app.config['DATABASE'])

    # Helper decorators for authentication
    def login_required(f):
        def wrapper(*args, **kwargs):
            if 'user_id' not in session:
                return jsonify({'error': 'You must be logged in to perform this action.'}), 401
            return f(*args, **kwargs)
        wrapper.__name__ = f.__name__
        return wrapper

    def admin_required(f):
        def wrapper(*args, **kwargs):
            if 'user_id' not in session:
                return jsonify({'error': 'You must be logged in to perform this action.'}), 401
            if not session.get('is_admin'):
                return jsonify({'error': 'Administrative privileges are required.'}), 403
            return f(*args, **kwargs)
        wrapper.__name__ = f.__name__
        return wrapper

    # Authentication endpoints
    @app.route('/login', methods=['POST'])
    def login() -> Any:
        data = request.get_json(silent=True) or {}
        username = data.get('username')
        password = data.get('password')
        if not username or not password:
            return jsonify({'error': 'Username and password are required.'}), 400
        user = db.authenticate_user(username, password, path=app.config['DATABASE'])
        if user is None:
            return jsonify({'error': 'The provided credentials do not match our records.'}), 401
        # Establish session
        session['user_id'] = user['user_id']
        session['username'] = user['username']
        session['is_admin'] = bool(user['is_admin'])
        return jsonify({'message': 'Logged in successfully.', 'user_id': user['user_id'], 'username': user['username'], 'is_admin': bool(user['is_admin'])})

    @app.route('/logout', methods=['GET'])
    @login_required
    def logout() -> Any:
        session.clear()
        return jsonify({'message': 'You have been logged out.'})

    # User management endpoint (admin only)
    @app.route('/users', methods=['POST'])
    @admin_required
    def create_user() -> Any:
        data = request.get_json(silent=True) or {}
        username = data.get('username')
        password = data.get('password')
        is_admin_flag = bool(data.get('is_admin', False))
        if not username or not password:
            return jsonify({'error': 'Username and password are required.'}), 400
        try:
            new_user_id = db.create_user(username, password, is_admin_flag, path=app.config['DATABASE'])
            return jsonify({'message': 'User created successfully.', 'user_id': new_user_id})
        except Exception as e:
            return jsonify({'error': f'Unable to create user: {str(e)}'}), 400

    # Category endpoints
    @app.route('/categories', methods=['GET'])
    def list_categories() -> Any:
        cats = db.list_categories(path=app.config['DATABASE'])
        return jsonify([dict(row) for row in cats])

    @app.route('/categories', methods=['POST'])
    @admin_required
    def create_category() -> Any:
        data = request.get_json(silent=True) or {}
        name = data.get('name')
        description = data.get('description')
        if not name:
            return jsonify({'error': 'Category name is required.'}), 400
        try:
            category_id = db.create_category(name, description, path=app.config['DATABASE'])
            return jsonify({'message': 'Category created successfully.', 'category_id': category_id})
        except Exception as e:
            return jsonify({'error': f'Unable to create category: {str(e)}'}), 400

    # Submission period endpoints
    @app.route('/periods', methods=['GET'])
    def list_periods() -> Any:
        category_id = request.args.get('category_id', type=int)
        periods = db.list_submission_periods(category_id=category_id, path=app.config['DATABASE'])
        return jsonify([dict(row) for row in periods])

    @app.route('/periods', methods=['POST'])
    @admin_required
    def create_period() -> Any:
        data = request.get_json(silent=True) or {}
        category_id = data.get('category_id')
        start_time_str = data.get('start_time')
        end_time_str = data.get('end_time')
        if not all([category_id, start_time_str, end_time_str]):
            return jsonify({'error': 'category_id, start_time and end_time are required.'}), 400
        try:
            start_time = datetime.fromisoformat(start_time_str)
            end_time = datetime.fromisoformat(end_time_str)
        except ValueError:
            return jsonify({'error': 'start_time and end_time must be valid ISO formatted timestamps.'}), 400
        try:
            period_id = db.create_submission_period(int(category_id), start_time, end_time, path=app.config['DATABASE'])
            return jsonify({'message': 'Submission period created successfully.', 'period_id': period_id})
        except ValueError as ve:
            return jsonify({'error': str(ve)}), 400
        except Exception as e:
            return jsonify({'error': f'Unable to create submission period: {str(e)}'}), 400

    # Submission endpoint
    @app.route('/submit', methods=['POST'])
    @login_required
    def submit() -> Any:
        data = request.get_json(silent=True) or {}
        period_id = data.get('period_id')
        content = data.get('content')
        if not period_id or content is None:
            return jsonify({'error': 'period_id and content are required.'}), 400
        try:
            submission_id = db.create_submission(
                user_id=session['user_id'],
                period_id=int(period_id),
                content=str(content),
                path=app.config['DATABASE']
            )
            return jsonify({'message': 'Submission accepted.', 'submission_id': submission_id})
        except ValueError as ve:
            return jsonify({'error': str(ve)}), 400
        except Exception as e:
            return jsonify({'error': f'Unable to create submission: {str(e)}'}), 400

    # Training data retrieval
    @app.route('/training_data/<int:submission_id>', methods=['GET'])
    @login_required
    def get_training_data(submission_id: int) -> Any:
        # Optional as_of parameter to reconstruct historical data
        as_of_param = request.args.get('as_of')
        as_of_dt: Optional[datetime] = None
        if as_of_param:
            try:
                as_of_dt = datetime.fromisoformat(as_of_param)
            except ValueError:
                return jsonify({'error': 'Invalid as_of timestamp.'}), 400
        # Check that user owns the submission or is admin
        # Basic ownership enforcement; admin can view all
        try:
            # Get submission row
            with db.connect_db(app.config['DATABASE']) as conn:
                sub = conn.execute('SELECT user_id FROM submissions WHERE submission_id = ?', (submission_id,)).fetchone()
                if not sub:
                    return jsonify({'error': 'Submission not found.'}), 404
                if not session.get('is_admin') and sub['user_id'] != session['user_id']:
                    return jsonify({'error': 'You do not have permission to view this submission.'}), 403
        except Exception:
            return jsonify({'error': 'Unable to verify submission ownership.'}), 400
        # Retrieve training data
        records = db.get_training_data_by_submission(submission_id, path=app.config['DATABASE'], as_of=as_of_dt)
        return jsonify(records)

    # Training data editing
    @app.route('/training_data/edit', methods=['POST'])
    @admin_required
    def edit_training_data() -> Any:
        data = request.get_json(silent=True) or {}
        data_id = data.get('data_id')
        field = data.get('field')
        new_value = data.get('new_value')
        if not all([data_id, field, new_value]):
            return jsonify({'error': 'data_id, field and new_value are required.'}), 400
        try:
            edit_id = db.edit_training_data(int(data_id), field, str(new_value), editor_id=session['user_id'], path=app.config['DATABASE'])
            return jsonify({'message': 'Edit recorded.', 'edit_id': edit_id})
        except ValueError as ve:
            return jsonify({'error': str(ve)}), 400
        except Exception as e:
            return jsonify({'error': f'Unable to record edit: {str(e)}'}), 400

    # Export JSONL for a category and period
    @app.route('/export/<int:category_id>/<int:period_id>', methods=['GET'])
    @admin_required
    def export_jsonl(category_id: int, period_id: int) -> Any:
        as_of_param = request.args.get('as_of')
        as_of_dt: Optional[datetime] = None
        if as_of_param:
            try:
                as_of_dt = datetime.fromisoformat(as_of_param)
            except ValueError:
                return jsonify({'error': 'Invalid as_of timestamp.'}), 400
        lines = db.get_training_data_jsonl(category_id, period_id, path=app.config['DATABASE'], as_of=as_of_dt)
        # Combine lines separated by newline as a single response body
        response_body = "\n".join(lines)
        return app.response_class(response=response_body, status=200, mimetype='application/json')

    return app


if __name__ == '__main__':
    # When executed directly, create an app using the default database path
    # and run it. A secret key is derived from environment or generated.
    flask_app = create_app()
    flask_app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))