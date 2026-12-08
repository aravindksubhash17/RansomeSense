from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from monitor.contracts import Batch, Heartbeat, utcnow
from monitor.server.auth import Auth
from monitor.server.db import Store, Conflict
from contextlib import asynccontextmanager
import asyncio
import logging
import json
from monitor.server.views import register_views, endpoint_views
from monitor.server.rules import RuleConfig

class BodyLimit:
    def __init__(self, app, limit=524288):
        self.app, self.limit = app, limit

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        chunks, total = [], 0
        while True:
            message = await receive()
            if message['type'] == 'http.disconnect':
                return
            total += len(message.get('body',b''))
            if total > self.limit:
                return await JSONResponse({'detail':'Request too large'},status_code=413)(scope,receive,send)
            chunks.append(message)
            if not message.get('more_body',False):
                break
        async def replay():
            return chunks.pop(0) if chunks else await receive()
        return await self.app(scope,replay,send)

class Login(BaseModel):
    password: str = Field(max_length=1024)

def create_app(settings):
    @asynccontextmanager
    async def lifespan(app):
        async def maintenance():
            last_prune = 0.
            while True:
                try:
                    await asyncio.to_thread(store.close_due_windows, utcnow())
                    if asyncio.get_running_loop().time() - last_prune >= 60:
                        await asyncio.to_thread(store.prune, utcnow(), settings.retention_days)
                        last_prune = asyncio.get_running_loop().time()
                    app.state.maintenance_error = False
                except Exception:
                    app.state.maintenance_error = True
                    logging.getLogger(__name__).error('Window maintenance failed; retrying')
                await asyncio.sleep(1)
        task = asyncio.create_task(maintenance())
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.maintenance_error = False
    app.add_middleware(BodyLimit)
    hybrid = None
    if settings.hybrid_bundle:
        from monitor.ml.hybrid import HybridEngine
        hybrid = HybridEngine(settings.hybrid_bundle)
    store = Store(settings.directory / 'monitor.db', RuleConfig(**settings.rules), hybrid)
    auth = Auth(settings)
    app.state.store, app.state.auth = store, auth
    evaluation = None
    report_error = None
    try:
        if settings.evaluation_report and settings.evaluation_report.is_file():
            if settings.evaluation_report.stat().st_size > 2_000_000:
                raise ValueError('Report too large')
            evaluation = json.loads(settings.evaluation_report.read_text(encoding='utf-8'))
            if not isinstance(evaluation,dict) or not {'held_out','model_version','recorded_at'} <= evaluation.keys():
                raise ValueError('Invalid report schema')
    except (ValueError, OSError) as error:
        evaluation, report_error = None, type(error).__name__

    @app.get('/api/evaluation')
    def evaluation_report(request: Request):
        auth.require_operator(request)
        return dict(report=evaluation, report_error=report_error,
                    matches_active_model=bool(hybrid and evaluation and evaluation.get('model_version') == hybrid.version))

    dataset_evaluation, dataset_error = None, None
    try:
        if settings.dataset_evaluation_report and settings.dataset_evaluation_report.is_file():
            if settings.dataset_evaluation_report.stat().st_size > 2_000_000:
                raise ValueError('Report too large')
            dataset_evaluation = json.loads(settings.dataset_evaluation_report.read_text(encoding='utf-8'))
            if not isinstance(dataset_evaluation,dict) or not isinstance(dataset_evaluation.get('experiments'),list):
                raise ValueError('Invalid dataset report')
    except (ValueError,OSError) as error:
        dataset_evaluation, dataset_error = None, type(error).__name__

    @app.get('/api/dataset-evaluation')
    def dataset_report(request: Request):
        auth.require_operator(request)
        return dict(report=dataset_evaluation,report_error=dataset_error)

    def endpoint_auth(request, endpoint_id):
        authorization = request.headers.get('authorization','')
        if not authorization.startswith('Bearer ') or not store.authenticate(endpoint_id,authorization[7:]):
            raise HTTPException(401, 'Invalid endpoint credentials')

    @app.post('/api/events')
    def ingest(batch: Batch, request: Request):
        endpoint_auth(request,batch.endpoint_id)
        try:
            return store.ingest(batch.endpoint_id,batch.events,utcnow())
        except Conflict as error:
            raise HTTPException(409,str(error)) from None

    @app.post('/api/heartbeat')
    def heartbeat(health: Heartbeat, request: Request):
        endpoint_auth(request,health.endpoint_id)
        store.heartbeat(health)
        return {'ok':True}

    @app.post('/auth/login')
    def login(body: Login, request: Request):
        token = auth.login(request,body.password)
        response = JSONResponse({'ok':True})
        response.set_cookie('session',token,max_age=28800,httponly=True,samesite='strict',secure=settings.secure_cookie)
        return response

    @app.post('/auth/logout')
    def logout(request: Request):
        auth.check_origin(request)
        response = JSONResponse({'ok':True})
        response.delete_cookie('session')
        return response

    @app.get('/api/endpoints')
    def endpoints(request: Request):
        auth.require_operator(request)
        return {'items':endpoint_views(store),'maintenance_error':app.state.maintenance_error,
                'detection':dict(mode='hybrid' if hybrid else 'rules_only', error=store.hybrid_error,
                                 version=hybrid.version if hybrid else None,
                                 models=list(hybrid.model_names) if hybrid else [])}

    register_views(app,store,auth)
    @app.middleware('http')
    async def security_headers(request, call_next):
        response=await call_next(request)
        response.headers['X-Content-Type-Options']='nosniff'
        response.headers['X-Frame-Options']='DENY'
        response.headers['Referrer-Policy']='no-referrer'
        response.headers['Cache-Control']='no-store'
        response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'"
        return response
    return app
