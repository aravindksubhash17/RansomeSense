import json
import pytest

def test_provision_file_and_agent_identity(tmp_path):
    from monitor.server.cli import provision
    from monitor.server.config import ServerSettings
    from monitor.agent.cli import load_agent
    server=tmp_path/'server'; ServerSettings.initialize(server,'a-long-password')
    credential=tmp_path/'agent.secret'
    provision(server,'vm-01',credential,'http://127.0.0.1:8765')
    root=tmp_path/'watched';root.mkdir()
    config=tmp_path/'agent.toml'
    config.write_text('root = "watched"\nstate = "state"\ncredential_file = "agent.secret"\n')
    settings=load_agent(config)
    assert settings['endpoint_id']=='vm-01' and settings['root']==root
    assert load_agent(config)['endpoint_id']=='vm-01'
    value=json.loads(credential.read_text());value['endpoint_id']='other';credential.write_text(json.dumps(value))
    with pytest.raises(ValueError):
        load_agent(config)

def test_remote_http_requires_explicit_opt_in(tmp_path):
    from monitor.agent.cli import load_agent
    (tmp_path/'root').mkdir()
    (tmp_path/'agent.secret').write_text(json.dumps({'endpoint_id':'vm-1','secret':'token','server_url':'http://192.168.56.1:8765'}))
    config=tmp_path/'agent.toml';config.write_text('root="root"\nstate="state"\ncredential_file="agent.secret"\n')
    with pytest.raises(ValueError):
        load_agent(config)
