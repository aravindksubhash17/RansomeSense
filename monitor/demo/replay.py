"""Replay JSONL telemetry for ingestion testing; never generates live alerts."""
import argparse
import json
from pathlib import Path
import httpx
from monitor.contracts import Event

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--credentials',type=Path,required=True)
    parser.add_argument('--events',type=Path,required=True)
    args=parser.parse_args()
    credentials=json.loads(args.credentials.read_text())
    with httpx.Client(timeout=10,follow_redirects=False,trust_env=False) as client, args.events.open() as source:
        batch=[];total=0
        def send(rows):
            response=client.post(credentials['server_url']+'/api/events',headers={'Authorization':'Bearer '+credentials['secret']},
                json={'endpoint_id':credentials['endpoint_id'],'events':rows})
            response.raise_for_status()
        for line in source:
            value=json.loads(line);value['source']='replay'
            batch.append(Event(**value).model_dump(mode='json'))
            if len(batch)==100:
                send(batch);total+=len(batch);batch=[]
        if batch:send(batch);total+=len(batch)
    print(f'Imported {total} replay events. Excluded from live scoring.')

if __name__=='__main__':main()
