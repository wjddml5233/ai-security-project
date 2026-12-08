import sqlite3

conn = sqlite3.connect('users.db')
cursor = conn.cursor()

cursor.execute('DROP TABLE IF EXISTS users')

cursor.execute('''
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT,
    password TEXT
)
''')

cursor.execute(
    "INSERT INTO users (username, password) VALUES (?, ?)",
    ('admin', '1234')
)

conn.commit()
conn.close()

print("데이터베이스 생성 완료")
