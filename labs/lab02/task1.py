import hashlib
import hmac
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

PASSWORD_ITERATIONS = 200_000
SESSION_TIMEOUT_SEC = 900


class User:
    def __init__(
        self,
        username: str,
        email: str,
        role: str = "user",
        active: bool = True,
    ):
        self.username = username
        self._email = ""
        self.email = email
        self.role = role
        self.active = active
        self.__password_hash = b""
        self.__password_salt = b""

    @property
    def email(self) -> str:
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        pattern = r"^[A-Za-z][A-Za-z0-9_]{2,63}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise ValueError("Некоректний формат email.")
        self._email = value

    def set_password(self, password: str) -> None:
        if not isinstance(password, str) or len(password) < 8:
            raise ValueError("Пароль повинен містити щонайменше 8 символів.")

        self.__password_salt = os.urandom(16)
        self.__password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PASSWORD_ITERATIONS,
        )

    def check_password(self, password: str) -> bool:
        if not self.__password_hash:
            return False

        candidate = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            self.__password_salt,
            PASSWORD_ITERATIONS,
        )
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        self.active = False

    def __str__(self) -> str:
        return (
            f"User(username={self.username}, email={self.email}, "
            f"role={self.role}, active={self.active})"
        )


class Admin(User):
    def __init__(
        self,
        username: str,
        email: str,
        permissions: set[str] | None = None,
    ):
        super().__init__(username, email, role="admin")
        self.permissions = set(permissions or set())

    def grant_permission(self, permission: str) -> None:
        self.permissions.add(permission)

    def revoke_permission(self, permission: str) -> None:
        self.permissions.discard(permission)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def __str__(self) -> str:
        return f"{super().__str__()}, permissions={sorted(self.permissions)}"


@dataclass
class AuditEntry:
    timestamp: datetime
    username: str
    action: str


class Session:
    def __init__(self, ip: str):
        self.ip = ip
        self.login_time = datetime.now(UTC)
        self.last_activity = self.login_time

    def touch(self) -> None:
        self.last_activity = datetime.now(UTC)

    def is_active(self, timeout_sec: int) -> bool:
        if timeout_sec <= 0:
            raise ValueError("Час тайм-ауту повинен бути додатним.")

        elapsed = datetime.now(UTC) - self.last_activity
        return elapsed < timedelta(seconds=timeout_sec)


class AuditLog:
    def __init__(self):
        self.records: list[AuditEntry] = []

    def add_log(self, username: str, action: str) -> None:
        self.records.append(
            AuditEntry(
                timestamp=datetime.now(UTC),
                username=username,
                action=action,
            )
        )

    def show_all(self) -> None:
        if not self.records:
            print("Журнал аудиту порожній.")
            return

        for record in self.records:
            print(
                f"[{record.timestamp.isoformat()}] {record.username}: {record.action}"
            )


class UserAccount:
    def __init__(
        self,
        user: User,
        audit_log: AuditLog | None = None,
    ):
        self.user = user
        self.session: Session | None = None
        self.audit_log = audit_log or AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        if (
            username != self.user.username
            or not self.user.active
            or not self.user.check_password(password)
        ):
            self.audit_log.add_log(username, "login_failure")
            return False

        self.session = Session(ip)
        self.session.touch()
        self.audit_log.add_log(username, "login_success")
        return True

    def is_authenticated(self) -> bool:
        if self.session is None:
            return False

        if not self.session.is_active(SESSION_TIMEOUT_SEC):
            self.session = None
            return False

        return True

    def logout(self) -> None:
        if self.session is not None:
            self.audit_log.add_log(self.user.username, "logout")
            self.session = None

    def __getitem__(self, key: str):
        allowed = {"user", "session", "audit_log"}
        if key not in allowed:
            raise KeyError(key)
        return getattr(self, key)

    def __setitem__(self, key: str, value) -> None:
        allowed_types = {
            "user": User,
            "session": (Session, type(None)),
            "audit_log": AuditLog,
        }

        if key not in allowed_types:
            raise KeyError(key)

        if not isinstance(value, allowed_types[key]):
            raise TypeError(f"Неправильний тип значення для {key}.")

        setattr(self, key, value)
