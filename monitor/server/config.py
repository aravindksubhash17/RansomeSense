from dataclasses import dataclass, field
from pathlib import Path
import hashlib
import json
import secrets

def password_hash(password: str, salt: str) -> str:
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()

@dataclass
class ServerSettings:
    directory: Path
    password_salt: str
    password_digest: str
    session_key: str
    secure_cookie: bool = False
    retention_days: int = 7
    rules: dict = field(default_factory=dict)
    hybrid_bundle: Path | None = None
    evaluation_report: Path | None = None
    dataset_evaluation_report: Path | None = None

    @classmethod
    def initialize(cls, directory: Path, password: str):
        directory = Path(directory).resolve()
        directory.mkdir(parents=True, exist_ok=True)
        if len(password) < 12:
            raise ValueError('Use an operator password of at least 12 characters')
        salt = secrets.token_hex(16)
        data = dict(password_salt=salt, password_digest=password_hash(password,salt), session_key=secrets.token_hex(32))
        with (directory / 'server.secret').open('x', encoding='utf-8') as f:
            json.dump(data, f)
        return cls(directory=directory, **data)

    @classmethod
    def load(cls, directory: Path):
        directory = Path(directory).resolve()
        return cls(directory=directory, **json.loads((directory/'server.secret').read_text()))
