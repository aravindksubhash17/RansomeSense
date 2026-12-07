import hmac
import time
from collections import OrderedDict
from threading import Lock
from fastapi import HTTPException
from itsdangerous import URLSafeTimedSerializer, BadSignature
from monitor.server.config import password_hash

class Auth:
    def __init__(self, settings):
        self.settings = settings
        self.serializer = URLSafeTimedSerializer(settings.session_key, salt='operator-v1')
        self.failures = OrderedDict()
        self.lock = Lock()

    def check_origin(self, request):
        origin = request.headers.get('origin')
        if origin and origin != str(request.base_url).rstrip('/'):
            raise HTTPException(403, 'Cross-origin request rejected')

    def login(self, request, password):
        self.check_origin(request)
        address = request.client.host if request.client else 'unknown'
        now = time.monotonic()
        with self.lock:
            recent = [t for t in self.failures.get(address,[]) if now-t < 300]
            if len(recent) >= 5:
                raise HTTPException(429, 'Too many attempts; wait five minutes')
            valid = hmac.compare_digest(password_hash(password, self.settings.password_salt), self.settings.password_digest)
            if not valid:
                self.failures[address] = recent + [now]
                if len(self.failures) > 10000:
                    self.failures.popitem(last=False)
                raise HTTPException(401, 'Invalid credentials')
            self.failures.pop(address, None)
        return self.serializer.dumps({'role':'operator'})

    def require_operator(self, request):
        try:
            value = self.serializer.loads(request.cookies.get('session',''), max_age=28800)
            if value != {'role':'operator'}:
                raise BadSignature('Invalid role')
        except BadSignature:
            raise HTTPException(401, 'Sign in required') from None
