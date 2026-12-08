"""기존 Flask 게시판의 최소 회귀 테스트. 격리된 환경에서만 실행할 것.

개발 의도로 남겨둔 보안 취약 코드를 이 테스트에서 수정하지 않음.
"""
import sqlite3
import pytest

flask = pytest.importorskip('flask')


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    conn = sqlite3.connect('users.db')
    conn.executescript('''
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT);
        CREATE TABLE posts (id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT,
                            content TEXT, author TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);
        INSERT INTO users (username, password) VALUES ('admin','1234');
    ''')
    conn.close()
    from app import app
    app.config.update(TESTING=True)
    with app.test_client() as c:
        yield c


def test_login_success(client):
    result = client.post('/login', data={'username':'admin', 'password':'1234'})
    assert result.status_code == 302
    assert result.headers['Location'].endswith('/board')


def test_login_fail(client):
    result = client.post('/login', data={'username':'admin', 'password':'wrong'})
    assert result.status_code == 200
    assert '로그인' in result.get_data(as_text=True) or '실패' in result.get_data(as_text=True)


def test_write_and_read_post(client):
    client.post('/login', data={'username':'admin', 'password':'1234'})
    response = client.post('/write', data={'title':'테스트 제목', 'content':'보안 점검 문장'})
    assert response.status_code == 302
    board = client.get('/board')
    assert board.status_code == 200 and '테스트 제목' in board.get_data(as_text=True)
    post = client.get('/post/1')
    assert post.status_code == 200 and '보안 점검 문장' in post.get_data(as_text=True)
