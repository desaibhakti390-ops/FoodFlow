import math, os, random, secrets, sqlite3
from datetime import date, timedelta
from functools import wraps
from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "db.sqlite")
PER_PAGE = 5
STATUSES = [(s, s) for s in ("Pending", "Preparing", "Delivered", "Cancelled")]
YES_NO = [("Yes", "Yes"), ("No", "No")]

# field = (column, label, type, options: list or SQL)
ENTITIES = {
    "food": dict(table="foods", title="Food Items", search=["name", "category"], filter="available", opts=YES_NO,
        sql="SELECT f.id,f.name,c.name category,f.price,f.available FROM foods f JOIN categories c ON c.id=f.category_id",
        fields=[("name", "Name", "text", None),
                ("category_id", "Category", "select", "SELECT id,name FROM categories ORDER BY name"),
                ("price", "Price (₹)", "money", None), ("available", "Available", "select", YES_NO)]),
    "category": dict(table="categories", title="Categories", search=["name", "description"], filter="active", opts=YES_NO,
        sql="SELECT id,name,description,active FROM categories",
        fields=[("name", "Name", "text", None), ("description", "Description", "text", None),
                ("active", "Active", "select", YES_NO)]),
    "customer": dict(table="customers", title="Customers", search=["name", "email", "phone"], filter="city",
        opts="SELECT DISTINCT city,city FROM customers ORDER BY city",
        sql="SELECT id,name,email,phone,city FROM customers",
        fields=[("name", "Name", "text", None), ("email", "Email", "email", None),
                ("phone", "Phone", "tel", None), ("city", "City", "text", None)]),
    "order": dict(table="orders", title="Orders", search=["customer", "food"], filter="status", opts=STATUSES,
        sql="""SELECT o.id,c.name customer,f.name food,o.quantity,o.quantity*o.unit_price total,o.status,o.order_date
               FROM orders o JOIN customers c ON c.id=o.customer_id JOIN foods f ON f.id=o.food_id""",
        fields=[("customer_id", "Customer", "select", "SELECT id,name FROM customers ORDER BY name"),
                ("food_id", "Food", "select", "SELECT id,name FROM foods ORDER BY name"),
                ("quantity", "Quantity", "qty", None), ("status", "Status", "select", STATUSES)]),
}

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db

@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.db.close()

def q(sql, args=()):
    return db().execute(sql, args).fetchall()

def options(src):
    return [tuple(r) for r in q(src)] if isinstance(src, str) else src

def can_write(kind):
    return session.get("role") == "admin" or kind in ("customer", "order")

def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT, role TEXT);
    CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT, active TEXT);
    CREATE TABLE IF NOT EXISTS foods(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
        category_id INTEGER NOT NULL REFERENCES categories(id), price REAL NOT NULL, available TEXT);
    CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT UNIQUE, phone TEXT, city TEXT);
    CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
        food_id INTEGER NOT NULL REFERENCES foods(id), quantity INTEGER NOT NULL, unit_price REAL NOT NULL,
        status TEXT, order_date TEXT);
    """)
    if q("SELECT 1 FROM users"):
        return
    with con:
        for u, p, r in [("admin", "admin123", "admin"), ("user", "user123", "user")]:
            con.execute("INSERT INTO users(username,password,role) VALUES(?,?,?)", (u, generate_password_hash(p), r))
        for n, d in [("Starters", "Light bites"), ("Main Course", "Hearty meals"),
                     ("Desserts", "Sweet treats"), ("Beverages", "Cool and hot drinks")]:
            con.execute("INSERT INTO categories(name,description,active) VALUES(?,?,'Yes')", (n, d))
        foods = [("Paneer Tikka",1,220), ("Veg Spring Roll",1,160), ("Chicken 65",1,240),
                 ("Veg Biryani",2,200), ("Chicken Biryani",2,280), ("Masala Dosa",2,90),
                 ("Gulab Jamun",3,80), ("Belgaum Kunda",3,120), ("Ice Cream",3,70),
                 ("Mango Lassi",4,90), ("Filter Coffee",4,40), ("Lime Soda",4,50)]
        con.executemany("INSERT INTO foods(name,category_id,price,available) VALUES(?,?,?,'Yes')", foods)
        for i, n in enumerate(["Aarav Patil", "Diya Kulkarni", "Rohan Desai", "Sneha Joshi",
                               "Imran Shaikh", "Priya Naik"]):
            con.execute("INSERT INTO customers(name,email,phone,city) VALUES(?,?,?,?)",
                (n, f"{n.split()[0].lower()}@example.com", f"900000000{i}", ["Belagavi", "Hubballi", "Pune"][i % 3]))
        random.seed(7)
        for _ in range(30):
            f = random.randrange(12)
            con.execute("INSERT INTO orders(customer_id,food_id,quantity,unit_price,status,order_date) VALUES(?,?,?,?,?,?)",
                (random.randint(1, 6), f + 1, random.randint(1, 4), foods[f][2], random.choice(STATUSES)[0],
                 str(date.today() - timedelta(days=random.randrange(7)))))

@app.before_request
def csrf():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)

def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if "role" not in session:
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped

@app.route("/")
def home():
    return render_template("home.html", foods=q("SELECT name,price FROM foods WHERE available='Yes' LIMIT 4"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        rows = q("SELECT * FROM users WHERE username=?", (request.form.get("username", ""),))
        if rows and check_password_hash(rows[0]["password"], request.form.get("password", "")):
            session.clear()
            session.update(user=rows[0]["username"], role=rows[0]["role"])
            return redirect(url_for("dashboard"))
        flash("Invalid username or password", "danger")
    return render_template("login.html")

@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))

@app.route("/dashboard")
@login_required
def dashboard():
    stats = {e["title"]: q(f"SELECT COUNT(*) FROM {e['table']}")[0][0] for e in ENTITIES.values()}
    stats["Revenue (₹)"] = q("SELECT COALESCE(SUM(quantity*unit_price),0) FROM orders WHERE status!='Cancelled'")[0][0]
    queries = [
        ("Orders by Status", "doughnut", "SELECT status,COUNT(*) FROM orders GROUP BY status"),
        ("Top Foods by Revenue", "bar", """SELECT f.name,SUM(o.quantity*o.unit_price) t FROM orders o
            JOIN foods f ON f.id=o.food_id WHERE status!='Cancelled' GROUP BY f.id ORDER BY t DESC LIMIT 5"""),
        ("Daily Revenue", "line", """SELECT order_date,SUM(quantity*unit_price) FROM orders
            WHERE status!='Cancelled' GROUP BY order_date ORDER BY order_date""")]
    charts = []
    for title, kind, sql in queries:
        rows = q(sql)
        charts.append(dict(title=title, type=kind, labels=[r[0] for r in rows], data=[r[1] for r in rows]))
    return render_template("dashboard.html", stats=stats, charts=charts)

def get_entity(kind):
    return ENTITIES.get(kind) or abort(404)

@app.route("/<kind>")
@login_required
def view(kind):
    e = get_entity(kind)
    term, chosen = request.args.get("q", "").strip(), request.args.get("f", "")
    where = "(" + " OR ".join(f"{c} LIKE ?" for c in e["search"]) + ")"
    args = [f"%{term}%"] * len(e["search"])
    if chosen:
        where += f" AND {e['filter']}=?"
        args.append(chosen)
    base = f"FROM ({e['sql']}) WHERE {where}"
    pages = max(math.ceil(q(f"SELECT COUNT(*) {base}", args)[0][0] / PER_PAGE), 1)
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = q(f"SELECT * {base} ORDER BY id DESC LIMIT ? OFFSET ?", args + [PER_PAGE, (page - 1) * PER_PAGE])
    return render_template(f"{kind}_view.html", mode="list", kind=kind, e=e, rows=rows, page=page,
                           pages=pages, term=term, chosen=chosen, choices=options(e["opts"]),
                           writable=can_write(kind))

def clean(e):
    data = {}
    for col, label, typ, src in e["fields"]:
        val = request.form.get(col, "").strip()
        if not val:
            raise ValueError(f"{label} is required")
        if typ == "select" and val not in [str(v) for v, _ in options(src)]:
            raise ValueError(f"Invalid {label}")
        if typ in ("money", "qty"):
            val = float(val) if typ == "money" else int(val)
            if not math.isfinite(val) or not 0 < val <= 100000:
                raise ValueError(f"{label} must be between 1 and 100000")
        data[col] = val
    return data

@app.route("/<kind>/add", methods=["GET", "POST"])
@app.route("/<kind>/<int:id>/edit", methods=["GET", "POST"])
@login_required
def form(kind, id=None):
    e = get_entity(kind)
    if not can_write(kind):
        abort(403)
    old = None
    if id is not None:
        found = q(f"SELECT * FROM {e['table']} WHERE id=?", (id,))
        old = dict(found[0]) if found else abort(404)
    if request.method == "POST":
        try:
            data = clean(e)
            if kind == "order" and (not old or old["food_id"] != int(data["food_id"])):
                food = q("SELECT price,available FROM foods WHERE id=?", (data["food_id"],))[0]
                if food["available"] != "Yes":
                    raise ValueError("That food item is unavailable")
                data["unit_price"] = food["price"]
            if kind == "order" and not old:
                data["order_date"] = str(date.today())
            with db() as con:
                if old:
                    sets = ",".join(f"{c}=?" for c in data)
                    con.execute(f"UPDATE {e['table']} SET {sets} WHERE id=?", [*data.values(), id])
                else:
                    marks = ",".join("?" * len(data))
                    con.execute(f"INSERT INTO {e['table']}({','.join(data)}) VALUES({marks})", list(data.values()))
            flash("Saved successfully", "success")
            return redirect(url_for("view", kind=kind))
        except ValueError as err:
            flash(str(err), "danger")
        except sqlite3.IntegrityError:
            flash("A record with that name or email already exists", "danger")
    vals = request.form if request.method == "POST" else (old or {})
    fields = [(c, l, t, options(s) if s else None) for c, l, t, s in e["fields"]]
    return render_template(f"{kind}_add.html", mode="form", kind=kind, e=e, fields=fields, vals=vals, editing=bool(old))

@app.post("/<kind>/<int:id>/delete")
@login_required
def delete(kind, id):
    e = get_entity(kind)
    if not can_write(kind):
        abort(403)
    try:
        with db() as con:
            con.execute(f"DELETE FROM {e['table']} WHERE id=?", (id,))
        flash("Record deleted", "success")
    except sqlite3.IntegrityError:
        flash("Cannot delete: other records use this one", "danger")
    return redirect(url_for("view", kind=kind))

with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")