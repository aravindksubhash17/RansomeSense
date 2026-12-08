"""Download the user-requested CSV research sources, pinned for reproducibility."""
import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault('KAGGLEHUB_CACHE',str(ROOT/'runtime'/'kagglehub'))

if __name__ == '__main__':
    import kagglehub
    handles = ('joebeachcapital/ransomware-attacks/versions/1',
               'amdj3dax/ransomware-detection-data-set/versions/1',
               'cybermaxtools/kevscope-cve-kev-epss-daily/versions/34')
    downloads = {handle:kagglehub.dataset_download(handle) for handle in handles}
    destination = ROOT/'runtime'/'kaggle-audit'/'downloads.json'
    destination.parent.mkdir(parents=True,exist_ok=True)
    destination.write_text(json.dumps(downloads,indent=2),encoding='utf-8')
    print('Saved versioned dataset paths to '+str(destination))
