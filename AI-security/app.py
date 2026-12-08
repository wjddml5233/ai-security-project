from flask import Flask, render_template, request, redirect, url_for, session
import sqlite3

app = Flask(__name__)
app.secret_key = 'test-only-secret-key'


@app.route('/')
def home():
    if session.get('logged_in'):
        return redirect(url_for('board'))
    return redirect(url_for('login'))


@app.route('/board')
def board():
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    conn = sqlite3.connect('users.db')
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute('SELECT * FROM posts ORDER BY id DESC')
    posts = cursor.fetchall()

    conn.close()

    return render_template('index.html', posts=posts)


@app.route('/write', methods=['POST'])
def write():
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    title = request.form['title']
    content = request.form['content']
    author = session.get('username', 'user')

    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()

    cursor.execute(
        'INSERT INTO posts (title, content, author) VALUES (?, ?, ?)',
        (title, content, author)
    )

    conn.commit()
    conn.close()

    return redirect(url_for('board'))


@app.route('/post/<int:post_id>')
def view_post(post_id):
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    conn = sqlite3.connect('users.db')
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    cursor.execute('SELECT * FROM posts WHERE id = ?', (post_id,))
    post = cursor.fetchone()

    conn.close()

    if post is None:
        return "게시글을 찾을 수 없습니다.", 404

    can_delete = post['author'] == session.get('username')

    return render_template('post.html', post=post, can_delete=can_delete)


@app.route('/delete/<int:post_id>', methods=['POST'])
def delete_post(post_id):
    if not session.get('logged_in'):
        return redirect(url_for('login'))

    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()

    cursor.execute(
        'DELETE FROM posts WHERE id = ? AND author = ?',
        (post_id, session.get('username'))
    )

    conn.commit()
    conn.close()

    return redirect(url_for('board'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect('users.db')
        cursor = conn.cursor()

        query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
        cursor.execute(query)

        user = cursor.fetchone()
        conn.close()

        if user:
            session['logged_in'] = True
            session['username'] = user[1]
            return redirect(url_for('board'))
        else:
            return render_template('result.html', success=False)

    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5000, debug=True)