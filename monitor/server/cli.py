"""Run with python -m monitor.server.cli --help."""
import argparse
import getpass
import hashlib
import json
from pathlib import Path
import tomllib
from urllib.parse import urlparse
import uvicorn
from monitor.server.app import create_app
from monitor.server.config import ServerSettings
from monitor.server.db import Store

def matching_evaluation_report(bundle):
    """Prefer a saved report for this exact model, including the shipped v1."""
    docs=Path(__file__).resolve().parents[2]/'docs'
    default=docs/'hybrid-colpr-evaluation.json'
    if bundle:
        try:
            with (bundle/'manifest.json').open('rb') as stream:
                version=hashlib.file_digest(stream,'sha256').hexdigest()[:16]
            for report in (default,docs/'hybrid-evaluation.json'):
                try:
                    if report.stat().st_size <= 2_000_000:
                        payload=json.loads(report.read_text(encoding='utf-8'))
                        if isinstance(payload,dict) and payload.get('model_version') == version:
                            return report
                except (OSError,ValueError):
                    continue
        except OSError:
            pass  # The engine reports invalid bundles; optional reports do not.
    return default  # The API/UI explicitly labels unmatched or missing reports.

def provision(directory,endpoint_id,out,url):
    parsed=urlparse(url)
    if parsed.scheme not in {'http','https'} or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {'','/'}:
        raise ValueError('Use an HTTP(S) server origin without credentials or path')
    settings=ServerSettings.load(directory)
    out=Path(out);out.parent.mkdir(parents=True,exist_ok=True)
    # Reserve the file before creating a new endpoint to avoid accidental overwrite.
    with out.open('x',encoding='utf-8') as file:
        token=Store(settings.directory/'monitor.db').provision_endpoint(endpoint_id)
        json.dump(dict(endpoint_id=endpoint_id,secret=token,server_url=url.rstrip('/')),file,indent=2)

def main():
    parser=argparse.ArgumentParser(description='Sentinel central server')
    sub=parser.add_subparsers(dest='command',required=True)
    init=sub.add_parser('init');init.add_argument('--directory',type=Path,default=Path('runtime/server'))
    p=sub.add_parser('provision');p.add_argument('--directory',type=Path,default=Path('runtime/server'));p.add_argument('--endpoint-id',required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--url',default='http://127.0.0.1:8765')
    serve=sub.add_parser('serve');serve.add_argument('--config',type=Path);serve.add_argument('--directory',type=Path,default=Path('runtime/server'));serve.add_argument('--host',default='127.0.0.1');serve.add_argument('--port',type=int,default=8765);serve.add_argument('--allow-isolated-http',action='store_true');serve.add_argument('--tls-cert');serve.add_argument('--tls-key')
    args=parser.parse_args()
    if args.command=='init':
        password=getpass.getpass('New operator password (12+ characters): ')
        if password!=getpass.getpass('Repeat password: '):
            parser.error('Passwords did not match')
        ServerSettings.initialize(args.directory,password)
        print('Server initialized. Keep its runtime directory private.')
    elif args.command=='provision':
        provision(args.directory,args.endpoint_id,args.out,args.url)
        print('Endpoint provisioned. Credential saved to the requested file; do not share it publicly.')
    else:
        values={}
        if args.config:
            values=tomllib.loads(args.config.read_text())
            for key in ('host','port','allow_isolated_http','tls_cert','tls_key'):
                if key in values:setattr(args,key,values[key])
            args.directory=(args.config.parent/values.get('directory',str(args.directory))).resolve()
        if bool(args.tls_cert)!=bool(args.tls_key):
            parser.error('Both TLS certificate and key are required')
        if args.host not in {'127.0.0.1','localhost','::1'} and not(args.tls_cert or args.allow_isolated_http):
            parser.error('Remote binding requires TLS or --allow-isolated-http for an isolated demo network')
        settings=ServerSettings.load(args.directory)
        settings.secure_cookie=bool(args.tls_cert)
        settings.retention_days=int(values.get('retention_days',7))
        if not 1<=settings.retention_days<=365:
            parser.error('Retention must be between 1 and 365 days')
        settings.rules=values.get('rules',{})
        hybrid=values.get('hybrid',{})
        default_bundle=Path(__file__).resolve().parents[2]/'models'/'hybrid-colpr-v1'
        if hybrid.get('enabled',True):
            settings.hybrid_bundle=(args.config.parent/hybrid['bundle']).resolve() if args.config and hybrid.get('bundle') else default_bundle
            if not settings.hybrid_bundle.is_dir():
                parser.error('Hybrid bundle missing. Train with python -m monitor.ml.hybrid, or explicitly set [hybrid] enabled=false for rules only.')
        settings.evaluation_report=matching_evaluation_report(settings.hybrid_bundle)
        settings.dataset_evaluation_report=Path(__file__).resolve().parents[2]/'docs'/'kaggle-80-20.json'
        uvicorn.run(create_app(settings),host=args.host,port=args.port,ssl_certfile=args.tls_cert,ssl_keyfile=args.tls_key,proxy_headers=False,access_log=False)

if __name__=='__main__':
    main()
