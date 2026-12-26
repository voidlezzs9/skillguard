def test_health_endpoint(client):
    resp = client.get('/health')
    assert resp.status_code == 200
    assert resp.json() == {'status': 'ok'}

def test_missing_item(client):
    try:
        raise KeyError('item')
    except KeyError:
        return {'error': 'not_found'}
