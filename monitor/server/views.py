from datetime import datetime
from pathlib import Path
import json
from fastapi import Request, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from monitor.contracts import utcnow

def endpoint_status(last_seen,now):
    if last_seen is None:
        return 'never_seen'
    age=(now-last_seen).total_seconds()
    return 'offline' if age>60 else 'stale' if age>30 else 'online'

def endpoint_views(store):
    items=store.endpoints()
    now=utcnow()
    with store.connection() as db:
        for item in items:
            item['status']=endpoint_status(datetime.fromisoformat(item['heartbeat']) if item['heartbeat'] else None,now)
            item['event_count']=db.execute('SELECT COUNT(*) FROM events WHERE endpoint_id=?',(item['id'],)).fetchone()[0]
            item['alert_count']=db.execute('SELECT COUNT(*) FROM alerts WHERE endpoint_id=?',(item['id'],)).fetchone()[0]
            item['incident_count']=db.execute('SELECT COUNT(*) FROM incidents WHERE endpoint_id=?',(item['id'],)).fetchone()[0]
            row=db.execute('SELECT received_at-observed_at AS lag FROM events WHERE endpoint_id=? ORDER BY seq DESC LIMIT 1',(item['id'],)).fetchone()
            item['lag_seconds']=round(row['lag'],2) if row else None
            item['excluded_count']=db.execute("SELECT COUNT(*) FROM events WHERE endpoint_id=? AND eligibility!='live'",(item['id'],)).fetchone()[0]
    return items

def history(store,table,endpoint_id,cursor,limit):
    if table not in {'events','windows','alerts','incidents'}:
        raise ValueError('Unknown history')
    clauses,params=[],[]
    if endpoint_id:
        clauses.append('endpoint_id=?'); params.append(endpoint_id)
    if cursor:
        clauses.append('seq<?'); params.append(cursor)
    if table=='windows':
        clauses.append('closed=1')
    where=' WHERE '+' AND '.join(clauses) if clauses else ''
    with store.connection() as db:
        rows=db.execute(f'SELECT * FROM {table}{where} ORDER BY seq DESC LIMIT ?',params+[limit+1]).fetchall()
    items=[]
    for row in rows[:limit]:
        item=dict(row)
        for key in ('payload','features','decision','config'):
            if key in row.keys():
                value=json.loads(item.pop(key)) if item[key] else None
                if key=='payload':
                    item.update(value)
                else:
                    item[key]=value
        items.append(item)
    return {'items':items,'next_cursor':rows[limit-1]['seq'] if len(rows)>limit else None}

def register_views(app,store,auth):
    for table in ('events','windows','alerts','incidents'):
        def endpoint_factory(name):
            def read(request: Request, endpoint_id: str | None=Query(None,max_length=128),
                     cursor: int | None=Query(None,ge=1), limit: int=Query(50,ge=1,le=200)):
                auth.require_operator(request)
                return history(store,name,endpoint_id,cursor,limit)
            return read
        app.add_api_route('/api/'+table,endpoint_factory(table),methods=['GET'])
    @app.get('/api/incidents/{incident_id}/alerts')
    def incident_alerts(incident_id: int, request: Request, cursor: int | None=Query(None,ge=1), limit: int=Query(50,ge=1,le=200)):
        auth.require_operator(request)
        with store.connection() as db:
            rows=db.execute('SELECT seq,endpoint_id,payload FROM alerts WHERE incident_id=? AND (? IS NULL OR seq<?) ORDER BY seq DESC LIMIT ?',
                            (incident_id,cursor,cursor,limit+1)).fetchall()
        return dict(items=[dict(seq=r['seq'],endpoint_id=r['endpoint_id'],**json.loads(r['payload'])) for r in rows[:limit]],
                    next_cursor=rows[limit-1]['seq'] if len(rows)>limit else None)
    static=Path(__file__).parent/'static'
    app.mount('/static',StaticFiles(directory=static),name='static')
    @app.get('/')
    def index():
        return FileResponse(static/'index.html')
