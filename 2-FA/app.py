from flask import Flask, render_template, request, redirect, session
from flask_session import Session
import pyotp
import qrcode
import io
import base64

app = Flask(__name__)
app.secret_key = "super-secret-key"
app.config["SESSION_TYPE"] = "filesystem"
Session(app)

# In-memory user storage (use DB for real apps)
users = {} # username: {"password": "...", "secret": "...", "2fa_enabled": bool}

@app.route("/")
def home():
    if "user" not in session:
        return redirect("/login")
    return render_template("home.html", user=session["user"])

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if username in users:
            return "User already exists!"

        users[username] = {
            "password": password,
            "secret": "",
            "2fa_enabled": False
        }
        session["temp_user"] = username
        return redirect("/setup-2fa")

    return render_template("register.html")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        if username not in users or users[username]["password"] != password:
            return "Invalid username or password"

        session["temp_user"] = username

        if users[username]["2fa_enabled"]:
            return redirect("/verify-2fa")

        session["user"] = username
        return redirect("/")

    return render_template("login.html")

@app.route("/setup-2fa", methods=["GET", "POST"])
def setup_2fa():
    username = session.get("temp_user")
    if not username:
        return redirect("/login")

    # Create secret if not created
    if users[username]["secret"] == "":
        secret = pyotp.random_base32()
        users[username]["secret"] = secret

    secret = users[username]["secret"]
    otp_uri = pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name="MyWebsite")

    # Generate QR code
    qr = qrcode.make(otp_uri)
    buff = io.BytesIO()
    qr.save(buff, format="PNG")
    qr_img = base64.b64encode(buff.getvalue()).decode("utf-8")

    if request.method == "POST":
        code = request.form["code"]
        totp = pyotp.TOTP(secret)
        if totp.verify(code):
            users[username]["2fa_enabled"] = True
            session["user"] = username
            return redirect("/")
        else:
            return "Invalid code. Try again."

    return render_template("setup_2fa.html", qr_img=qr_img, secret=secret)

@app.route("/verify-2fa", methods=["GET", "POST"])
def verify_2fa():
    username = session.get("temp_user")
    if not username:
        return redirect("/login")

    if request.method == "POST":
        code = request.form["code"]
        secret = users[username]["secret"]
        totp = pyotp.TOTP(secret)

        if totp.verify(code):
            session["user"] = username
            return redirect("/")
        else:
            return "Invalid code"

    return render_template("verify_2fa.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

if __name__ == "__main__":
    app.run(debug=True)
