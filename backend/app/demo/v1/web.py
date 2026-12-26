from flask import Flask, make_response, redirect, request
from orders import connect

app = Flask(__name__)


def run_search(term):
    query = "SELECT name, price FROM products WHERE name LIKE '%" + term + "%'"
    return connect().execute(query).fetchall()


@app.route("/search")
def search():
    term = request.args.get("q", "").strip()
    rows = run_search(term)
    return f"<h1>{len(rows)} results for {term}</h1>"


@app.route("/invoice")
def invoice():
    number = request.args["number"]
    path = "invoices/" + number + ".pdf"
    with open(path, "rb") as file:
        return file.read()


@app.route("/login", methods=["POST"])
def login():
    response = make_response(redirect("/account"))
    response.set_cookie("user", request.form["name"])
    return response


@app.route("/leave")
def leave():
    return redirect(request.args["to"])
