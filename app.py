# these are the tools that the app needs
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
import sqlite3
import hashlib
import secrets

# create the app and set the secret key for sessions
app = Flask(__name__)
app.secret_key = "mylittleponny"


# make a secret token to protect the forms
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]

# templates can use this function
app.jinja_env.globals["csrf_token"] = csrf_token

# check the token before every post request
@app.before_request
def csrf_check():
    if request.method == "POST":
        token = session.get("csrf")
        if not token or request.form.get("csrf") != token:
            abort(400)

# name of the database file
DATABASE = "database.db"


# connect to the database
def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# create the tables from the sql file
def init_db():
    conn = get_db()
    with open("schema.sql", "r", encoding="utf-8") as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()


# do not save the real password only save its hash
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


# find the user who is logged in now
def current_user():
    if "user_id" not in session:
        return None
    conn = get_db()
    user = conn.execute(
        "SELECT id, username FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()
    conn.close()
    return user

# send the user to all pages
@app.context_processor
def inject_user():
    return dict(user=current_user())


# only logged in users can open some pages
def login_required(f):
    from functools import wraps

    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("You must enter for see this page!")
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return wrapper


# home page shows all posts and the newest is first
@app.route("/")
def index():
    conn = get_db()
    posts = conn.execute(
        """SELECT p.id, p.title, p.created_at, u.username
           FROM posts p JOIN users u ON p.user_id = u.id
           ORDER BY p.created_at DESC"""
    ).fetchall()
    conn.close()
    return render_template("index.html", posts=posts, user=current_user())


# register a new user and create an empty profile
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        # check the form data on the server
        error = None
        if not username or len(username) < 3:
            error = "Username should be 3 character at least"
        elif not password or len(password) < 4:
            error = "Password should be 4 character at least"

        if error:
            flash(error)
            return render_template("register.html")

        conn = get_db()
        try:
            conn.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (username, hash_password(password)),
            )
            user_id = conn.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()["id"]
            conn.execute(
                "INSERT INTO profiles (user_id, bio) VALUES (?, ?)", (user_id, "")
            )
            conn.commit()
            flash("Registration successful! You can enter now.")
            return redirect(url_for("login"))
        # this username is already in the database
        except sqlite3.IntegrityError:
            flash("This username already taken!")
            return render_template("register.html")
        finally:
            conn.close()

    return render_template("register.html")


# log in if the username and password are correct
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()

        if not username or not password:
            flash("You should enter username and password!")
            return render_template("login.html")

        conn = get_db()
        user = conn.execute(
            "SELECT id, username, password FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        conn.close()

        if user and user["password"] == hash_password(password):
            session["user_id"] = user["id"]
            flash("Login successful!")
            return redirect(url_for("index"))
        else:
            flash("Username or password incorrect.")
            return render_template("login.html")

    return render_template("login.html")


# log out and remove the user from the session
@app.route("/logout")
def logout():
    session.pop("user_id", None)
    flash("Log-out successful")
    return redirect(url_for("index"))


# create a new post with tags
@app.route("/post/new", methods=["GET", "POST"])
@login_required
def post_new():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()
        tags_str = request.form.get("tags", "").strip()

        if not title or len(title) < 3:
            flash("Header should 3 character at least")
            return render_template("post_form.html")
        if not content or len(content) < 5:
            flash("Content should 5 character at least")
            return render_template("post_form.html")

        conn = get_db()

        # do not add the same post two times
        same = conn.execute(
            "SELECT id FROM posts WHERE user_id = ? AND title = ? AND content = ?",
            (session["user_id"], title, content),
        ).fetchone()
        if same:
            conn.close()
            flash("This content already added")
            return redirect(url_for("post_detail", post_id=same["id"]))
        
        conn.execute(
            "INSERT INTO posts (title, content, user_id) VALUES (?, ?, ?)",
            (title, content, session["user_id"]),
        )
        # get the id of the new post
        post_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]

        # add the tags and connect them to the post
        if tags_str:
            for tag_name in tags_str.split(","):
                tag_name = tag_name.strip().upper()
                if not tag_name:
                    continue
                conn.execute(
                    "INSERT OR IGNORE INTO tags (name) VALUES (?)", (tag_name,)
                )
                tag_id = conn.execute(
                    "SELECT id FROM tags WHERE name = ?", (tag_name,)
                ).fetchone()["id"]
                conn.execute(
                    "INSERT OR IGNORE INTO post_tags (post_id, tag_id) VALUES (?, ?)",
                    (post_id, tag_id),
                )

        conn.commit()
        conn.close()
        flash("Content created successfuly")
        return redirect(url_for("post_detail", post_id=post_id))

    return render_template("post_form.html")


# open a random post
@app.route("/post/random")
def post_random():
    conn = get_db()
    post = conn.execute("SELECT id FROM posts ORDER BY RANDOM() LIMIT 1").fetchone()
    conn.close()
    if not post:
        flash("Content not found")
        return redirect(url_for("index"))
    return redirect(url_for("post_detail", post_id=post["id"]))


# show one post with its tags and comments
@app.route("/post/<int:post_id>")
def post_detail(post_id):
    conn = get_db()
    post = conn.execute(
        """SELECT p.*, u.username FROM posts p
           JOIN users u ON p.user_id = u.id WHERE p.id = ?""",
        (post_id,),
    ).fetchone()
    if not post:
        conn.close()
        flash("Content not found")
        return redirect(url_for("index"))


    tags = conn.execute(
        """SELECT t.name FROM tags t
           JOIN post_tags pt ON t.id = pt.tag_id
           WHERE pt.post_id = ?""",
        (post_id,),
    ).fetchall()


    comments = conn.execute(
        """SELECT c.content, c.created_at, u.username
           FROM comments c JOIN users u ON c.user_id = u.id
           WHERE c.post_id = ? ORDER BY c.created_at DESC""",
        (post_id,),
    ).fetchall()

    conn.close()
    return render_template(
        "post_detail.html",
        post=post,
        tags=tags,
        comments=comments,
        user=current_user(),
    )


# edit a post
@app.route("/post/<int:post_id>/edit", methods=["GET", "POST"])
@login_required
def post_edit(post_id):
    conn = get_db()
    post = conn.execute("SELECT * FROM posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        conn.close()
        flash("Content not found")
        return redirect(url_for("index"))

    # only the owner can edit it
    if post["user_id"] != session["user_id"]:
        conn.close()
        flash("You dont have permission for edit")
        return redirect(url_for("post_detail", post_id=post_id))

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        content = request.form.get("content", "").strip()
        if not title or len(title) < 3 or not content or len(content) < 5:
            flash("Header and content should be suitable to rules")
            conn.close()
            return render_template("post_form.html", post=post)

        conn.execute(
            "UPDATE posts SET title = ?, content = ? WHERE id = ?",
            (title, content, post_id),
        )
        conn.commit()
        conn.close()
        flash("Content Updated.")
        return redirect(url_for("post_detail", post_id=post_id))

    conn.close()
    return render_template("post_form.html", post=post)


# delete a post
@app.route("/post/<int:post_id>/delete", methods=["POST"])
@login_required
def post_delete(post_id):
    conn = get_db()
    post = conn.execute("SELECT user_id FROM posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        conn.close()
        flash("Content not found")
        return redirect(url_for("index"))

    # only the owner can delete it
    if post["user_id"] != session["user_id"]:
        conn.close()
        flash("You dont have permission to remove this content")
        return redirect(url_for("post_detail", post_id=post_id))

    # comments and tag links of this post are deleted too
    conn.execute("DELETE FROM posts WHERE id = ?", (post_id,))
    conn.commit()
    conn.close()
    flash("Content deleted.")
    return redirect(url_for("index"))


# add a comment to a post
@app.route("/post/<int:post_id>/comment", methods=["POST"])
@login_required
def comment_add(post_id):
    content = request.form.get("content", "").strip()
    if not content or len(content) < 2:
        flash("Comment should be 2 character at least")
        return redirect(url_for("post_detail", post_id=post_id))

    conn = get_db()
    post = conn.execute("SELECT id FROM posts WHERE id = ?", (post_id,)).fetchone()
    if not post:
        conn.close()
        flash("Content not found")
        return redirect(url_for("index"))

    conn.execute(
        "INSERT INTO comments (post_id, user_id, content) VALUES (?, ?, ?)",
        (post_id, session["user_id"], content),
    )
    conn.commit()
    conn.close()
    flash("Comment added.")
    return redirect(url_for("post_detail", post_id=post_id))


# show the profile of the user
@app.route("/profile")
@login_required
def profile():
    conn = get_db()
    user = conn.execute(
        "SELECT id, username FROM users WHERE id = ?", (session["user_id"],)
    ).fetchone()
    profile_data = conn.execute(
        "SELECT bio FROM profiles WHERE user_id = ?", (session["user_id"],)
    ).fetchone()
    conn.close()
    return render_template("profile.html", user=user, profile=profile_data)


# update the about me text
@app.route("/profile/update", methods=["POST"])
@login_required
def profile_update():
    bio = request.form.get("bio", "").strip()
    conn = get_db()
    conn.execute(
        "UPDATE profiles SET bio = ? WHERE user_id = ?",
        (bio, session["user_id"]),
    )
    conn.commit()
    conn.close()
    flash("Profile updated.")
    return redirect(url_for("profile"))


# start the app and prepare the database
if __name__ == "__main__":
    init_db()  
    app.run(debug=True)