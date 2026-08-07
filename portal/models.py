# portal/models.py
"""
In-memory user models for Flask-Login.
No database connection - all auth goes through remote API.
"""

from flask_login import UserMixin


class AdminUser(UserMixin):
    """
    In-memory admin user for Flask-Login session management.
    Created after successful API verification with role="admin".
    """

    def __init__(
        self,
        employee_id: int,
        employee_code: str = "",
        full_name: str = "",
        role: str = "admin",
    ):
        self.employee_id = employee_id
        self.employee_code = employee_code
        self.full_name = full_name
        self.role = role

    def get_id(self):
        """Required by Flask-Login. Returns unique identifier."""
        return f"admin_{self.employee_id}"

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"

    @property
    def is_manager(self) -> bool:
        return self.role in ("admin", "manager")

    def __repr__(self):
        return f"<AdminUser {self.employee_code} ({self.role})>"
