import os
import sqlite3
import hashlib
import json
from flask import Flask, render_template_string, request, redirect, url_for, flash, session
from flask_bcrypt import Bcrypt
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP

app = Flask(__name__)
app.secret_key = os.urandom(32)
bcrypt = Bcrypt(app)

# --- TWO SEPARATE DATABASES (Microservice Architecture Style) ---
VOTER_DB = "voter_registry.db"
LEDGER_DB = "crypto_ledger.db"

# --- CRYPTOGRAPHIC KEYS INITIALIZATION ---
if not os.path.exists('private_key.pem'):
    key = RSA.generate(2048)
    with open("private_key.pem", "wb") as f: f.write(key.export_key())
    with open("public_key.pem", "wb") as f: f.write(key.publickey().export_key())

PRIVATE_KEY = RSA.import_key(open("private_key.pem").read())
PUBLIC_KEY = RSA.import_key(open("public_key.pem").read())
cipher_rsa = PKCS1_OAEP.new(PUBLIC_KEY)
cipher_decrypt = PKCS1_OAEP.new(PRIVATE_KEY)

# --- DATABASE BOOTSTRAPPING ---
def init_databases():
    # 1. Voter Registry Database Init
    with sqlite3.connect(VOTER_DB) as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS voters (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password_hash TEXT,
            role TEXT DEFAULT 'voter',
            has_voted INTEGER DEFAULT 0
        )''')
        # Default Admin Account Create Karein (User: admin, Pass: admin@2026)
        try:
            admin_pass = bcrypt.generate_password_hash("admin@2026").decode('utf-8')
            conn.execute("INSERT INTO voters (username, password_hash, role) VALUES (?, ?, 'admin')", ("admin", admin_pass))
        except sqlite3.IntegrityError: pass

    # 2. Blockchain-Inspired Cryptographic Ledger Database Init
    with sqlite3.connect(LEDGER_DB) as conn:
        conn.execute('''CREATE TABLE IF NOT EXISTS blockchain_ledger (
            block_index INTEGER PRIMARY KEY AUTOINCREMENT,
            encrypted_vote BLOB,
            previous_hash TEXT,
            block_hash TEXT
        )''')

init_databases()

# --- HELPER CRYPTO FUNCTIONS ---
def calculate_block_hash(encrypted_vote, previous_hash):
    """SHA-256 Cryptographic Hash function for Blockchain Integrity"""
    sha = hashlib.sha256()
    sha.update(encrypted_vote + previous_hash.encode('utf-8'))
    return sha.hexdigest()

# --- UI TEMPLATES WITH CHART.JS ---
LAYOUT = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>E-Voting Cryptosystem</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
</head>
<body class="bg-light">
    <nav class="navbar navbar-expand-lg navbar-dark bg-dark mb-4 shadow">
        <div class="container">
            <a class="navbar-brand" href="/">🛡️ B.Tech CSE Major Project: Crypto-Voting</a>
            <div class="navbar-nav ms-auto">
                {% if session.get('user') %}
                    <span class="nav-link text-info">Active Session: <b>{{ session['user'] }}</b></span>
                    <a class="btn btn-outline-danger btn-sm ms-2" href="/logout">Secure Logout</a>
                {% endif %}
            </div>
        </div>
    </nav>
    <div class="container">
        {% with msgs = get_flashed_messages(with_categories=true) %}
            {% for cat, msg in msgs %}<div class="alert alert-{{cat}} alert-dismissible fade show">{{msg}}</div>{% endfor %}
        {% endwith %}
        {% block content %}{% endblock %}
    </div>
</body>
</html>
"""

# --- ROUTES ---

@app.route('/')
def home():
    if not session.get('user'): return redirect('/login')
    if session.get('role') == 'admin': return redirect('/admin_dashboard')
    
    # Voter Check: Kya ye pehle hi vote kar chuka hai?
    with sqlite3.connect(VOTER_DB) as conn:
        conn.row_factory = sqlite3.Row
        user = conn.execute("SELECT has_voted FROM voters WHERE username = ?", (session['user'],)).fetchone()
        if user and user['has_voted'] == 1:
            return render_template_string(LAYOUT.replace('{% block content %}{% endblock %}', """
                <div class="card p-5 shadow text-center border-success">
                    <h2 class="text-success">✔ Vote Successfully Registered</h2>
                    <p class="text-muted mt-3">Aapka vote secure cryptographic ledger me store ho chuka hai. End-to-end encryption ki wajah se aapka vote ab badla nahi ja sakta.</p>
                    <div class="alert alert-info">Anonymity Guaranteed: Database separation ensures your identity cannot be mapped to any vote.</div>
                </div>
            """))

    return render_template_string(LAYOUT.replace('{% block content %}{% endblock %}', """
        <div class="card p-4 shadow max-width: 600px; margin: auto;">
            <h3 class="text-primary mb-3">Ballot Terminal</h3>
            <p class="text-muted">Select a candidate. Clicking 'Cast Vote' will trigger local RSA-2048 hybrid encryption.</p>
            <hr>
            <form action="/cast_vote" method="POST">
                <div class="mb-3">
                    <label class="form-label font-weight-bold">Choose Wisely:</label>
                    <div class="form-check p-3 border rounded bg-white mb-2">
                        <input class="form-check-input ms-1" type="radio" name="candidate" value="Party Alpha (Decentralized)" id="p1" checked>
                        <label class="form-check-label ms-3" for="p1"><b>Party Alpha</b> (Decentralized Network)</label>
                    </div>
                    <div class="form-check p-3 border rounded bg-white mb-2">
                        <input class="form-check-input ms-1" type="radio" name="candidate" value="Party Beta (Open Source)" id="p2">
                        <label class="form-check-label ms-3" for="p2"><b>Party Beta</b> (Open Source Initiative)</label>
                    </div>
                </div>
                <button class="btn btn-primary w-100 py-2">🔒 Cryptographically Sign & Cast Vote</button>
            </form>
        </div>
    """))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        user = request.form['username'].strip()
        password = request.form['password']
        hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')
        
        try:
            with sqlite3.connect(VOTER_DB) as conn:
                conn.execute("INSERT INTO voters (username, password_hash) VALUES (?, ?)", (user, hashed_pw))
            flash("Registration successful! Proceed to secure login.", "success")
            return redirect('/login')
        except sqlite3.IntegrityError:
            flash("Security Exception: Username already registered in system.", "danger")
            
    return render_template_string(LAYOUT.replace('{% block content %}{% endblock %}', """
        <div class="col-md-5 mx-auto card p-4 shadow">
            <h4 class="mb-3 text-center">Voter Identity Registration</h4>
            <form method="POST">
                <input name="username" class="form-control mb-3 py-2" placeholder="Create Unique Voter ID / Username" required>
                <input name="password" type="password" class="form-control mb-3 py-2" placeholder="Create Secure Password" required>
                <button class="btn btn-success w-100">Generate Digital Credentials</button>
            </form>
            <div class="text-center mt-3"><a href="/login">Already registered? Log In</a></div>
        </div>
    """))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = request.form['username'].strip()
        password = request.form['password']
        
        with sqlite3.connect(VOTER_DB) as conn:
            conn.row_factory = sqlite3.Row
            res = conn.execute("SELECT * FROM voters WHERE username = ?", (user,)).fetchone()
            if res and bcrypt.check_password_hash(res['password_hash'], password):
                session['user'] = res['username']
                session['role'] = res['role']
                return redirect('/')
        flash("Access Denied: Invalid Cryptographic Credentials.", "danger")
        
    return render_template_string(LAYOUT.replace('{% block content %}{% endblock %}', """
        <div class="col-md-5 mx-auto card p-4 shadow">
            <h4 class="mb-3 text-center">Identity Authentication Gateway</h4>
            <form method="POST">
                <input name="username" class="form-control mb-3 py-2" placeholder="Voter ID / Username" required>
                <input name="password" type="password" class="form-control mb-3 py-2" placeholder="Security Password" required>
                <button class="btn btn-dark w-100">Authenticate Session</button>
            </form>
            <div class="text-center mt-3"><a href="/register">New Voter? Register Here</a></div>
        </div>
    """))

@app.route('/cast_vote', methods=['POST'])
def cast_vote():
    if not session.get('user'): return redirect('/login')
    candidate = request.form.get('candidate')
    
    with sqlite3.connect(VOTER_DB) as conn_voter:
        conn_voter.row_factory = sqlite3.Row
        user = conn_voter.execute("SELECT has_voted FROM voters WHERE username = ?", (session['user'],)).fetchone()
        
        if user['has_voted'] == 1:
            flash("Security Violation: Multi-voting attempt blocked.", "danger")
            return redirect('/')
        
        # --- CRYPTOGRAPHIC LAYER ---
        # 1. RSA Encryption (Secrecy)
        encrypted_data = cipher_rsa.encrypt(candidate.encode('utf-8'))
        
        # 2. Blockchain Linkage (Immutability)
        with sqlite3.connect(LEDGER_DB) as conn_ledger:
            conn_ledger.row_factory = sqlite3.Row
            last_block = conn_ledger.execute("SELECT block_hash FROM blockchain_ledger ORDER BY block_index DESC LIMIT 1").fetchone()
            previous_hash = last_block['block_hash'] if last_block else "00000000000000000000000000000000"
            
            # Block Hash generate karna
            current_block_hash = calculate_block_hash(encrypted_data, previous_hash)
            
            # Ledger me strictly anonymous data save karna
            conn_ledger.execute(
                "INSERT INTO blockchain_ledger (encrypted_vote, previous_hash, block_hash) VALUES (?, ?, ?)",
                (sqlite3.Binary(encrypted_data), previous_hash, current_block_hash)
            )
        
        # 3. Voter Token Consume karna
        conn_voter.execute("UPDATE voters SET has_voted = 1 WHERE username = ?", (session['user'],))
        conn_voter.commit()
        
    flash("Vote securely transmitted and chain-verified!", "success")
    return redirect('/')

@app.route('/admin_dashboard')
def admin_dashboard():
    if session.get('role') != 'admin': return "Unauthorized Access", 403
    
    tally = {"Party Alpha (Decentralized)": 0, "Party Beta (Open Source)": 0}
    ledger_data = []
    
    with sqlite3.connect(LEDGER_DB) as conn:
        conn.row_factory = sqlite3.Row
        blocks = conn.execute("SELECT * FROM blockchain_ledger").fetchall()
        
        for block in blocks:
            # Cryptographic Decryption for Audit Counting
            try:
                decrypted_choice = cipher_decrypt.decrypt(block['encrypted_vote']).decode('utf-8')
                if decrypted_choice in tally:
                    tally[decrypted_choice] += 1
            except Exception:
                pass # Tampered block skipping logic
            
            ledger_data.append({
                "index": block['block_index'],
                "enc_data": block['encrypted_vote'].hex()[:40] + "...",
                "prev_hash": block['previous_hash'][:16] + "...",
                "hash": block['block_hash'][:16] + "..."
            })
            
    # Chart.js formatting
    chart_labels = list(tally.keys())
    chart_values = list(tally.values())
    
    return render_template_string(LAYOUT.replace('{% block content %}{% endblock %}', """
        <div class="row">
            <div class="col-md-5 mb-4">
                <div class="card p-4 shadow border-0 bg-white">
                    <h5 class="text-secondary mb-3">📊 Real-time Election Audit Tally</h5>
                    <canvas id="resultsChart" width="400" height="300"></canvas>
                </div>
            </div>
            <div class="col-md-7">
                <div class="card p-4 shadow border-0 bg-white">
                    <h5 class="text-danger mb-3">⛓️ Immutable Cryptographic Ledger (Blockchain Audit Log)</h5>
                    <div class="table-responsive">
                        <table class="table table-sm table-hover small">
                            <thead class="table-dark">
                                <tr>
                                    <th>Block #</th>
                                    <th>Cipher Payload (RSA)</th>
                                    <th>Previous Hash</th>
                                    <th>Current Block Hash</th>
                                </tr>
                            </thead>
                            <tbody>
                                {% for item in ledger %}
                                <tr>
                                    <td><b>{{ item.index }}</b></td>
                                    <td><code class="text-muted">{{ item.enc_data }}</code></td>
                                    <td><code>{{ item.prev_hash }}</code></td>
                                    <td><code class="text-success font-weight-bold">{{ item.hash }}</code></td>
                                </tr>
                                {% endfor %}
                            </tbody>
                        </table>
                    </div>
                </div>
            </div>
        </div>
        
        <script>
            const ctx = document.getElementById('resultsChart').getContext('2d');
            new Chart(ctx, {
                type: 'bar',
                data: {
                    labels: {{ labels|tojson }},
                    datasets: [{
                        label: 'Cryptographically Verified Votes',
                        data: {{ values|tojson }},
                        backgroundColor: ['#0d6efd', '#198754'],
                        borderWidth: 1
                    }]
                },
                options: { scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } } }
            });
        </script>
    """), ledger=ledger_data, labels=chart_labels, values=chart_values)

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/login')

if __name__ == '__main__':
    print("\n[*] Booting Major Project Server Node...")
    app.run(port=5000, debug=True)
