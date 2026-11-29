import pytest
from backend.app.analysis.classifier import classify, load_model
from training.supervised import cleaned_source
from backend.app.analysis.static import analyze
from backend.app.main import app
from fastapi.testclient import TestClient

def test_no_execution_and_normalization(tmp_path):
    marker=tmp_path/'executed'
    code=f'"""SECRET DOC"""\n# SECRET COMMENT\nfrom pathlib import Path\nPath({str(marker)!r}).touch()\nx = eval(user_input)\n'
    cleaned,_=cleaned_source(code)
    assert 'SECRET' not in cleaned and 'eval' in cleaned
    assert classify(code)['status']=='completed'
    assert not marker.exists()

def test_api_classification_and_invalid_input():
    with TestClient(app) as client:
        response=client.post('/api/v1/analyze',json={'code':'x = eval(user_input)'})
        assert response.status_code==200
        assert response.json()['classification']['status']=='completed'
        assert client.post('/api/v1/analyze',json={'code':''}).status_code==422

def test_unavailable_model(monkeypatch):
    import backend.app.analysis.classifier as module
    def missing(): raise FileNotFoundError('Missing model')
    monkeypatch.setattr(module,'load_model',missing)
    with TestClient(app) as client:
        body=client.post('/api/v1/analyze',json={'code':'x = 1'}).json()
        assert body['classification']['status']=='unavailable'
        assert body['syntax_valid']

def test_supervised_metrics_endpoint():
    with TestClient(app) as client:
        body=client.get('/api/v1/model/supervised').json()
        assert body['examples']==454
        policies={(r['representation'],r['policy']) for r in body['summary']}
        assert ('cleaned','linearsvc') in policies and ('raw','ast_rules') in policies
        assert all('predictions' not in f for f in body['fold_selection'])


def test_unfamiliar_code_does_not_claim_safety():
    result = classify('def one_off_widget(data):\n    return data[::-1]\n')
    assert result['status'] == 'inconclusive'
    assert 'positive' not in result


def test_unfamiliar_injection_uses_static_evidence():
    code = 'def sort_inventory(conn, column):\n    return conn.execute(f"SELECT * FROM items ORDER BY {column}", ())\n'
    result = classify(code)
    assert result['status'] == 'completed'
    assert result['positive'] is True
    assert 'AST' in result['model']


def test_dynamic_sql_and_allowlisted_ordering():
    vulnerable = '''def rows(conn, sort_key):
    query = f"SELECT sku FROM stock ORDER BY {sort_key}"
    return conn.execute(query, ())
'''
    safe = '''def rows(conn, sort_key):
    columns = {"sku": "sku", "units": "units"}
    column = columns[sort_key]
    query = f"SELECT sku FROM stock ORDER BY {column}"
    return conn.execute(query, ())
'''
    assert any(a['cwe'] == 89 for a in analyze(vulnerable)['alerts'])
    assert not analyze(safe)['alerts']
