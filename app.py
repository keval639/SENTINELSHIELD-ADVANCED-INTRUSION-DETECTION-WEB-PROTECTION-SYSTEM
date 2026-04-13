import os
import json
import logging
import re
import time
from datetime import datetime
from flask import Flask, request, render_template_string, abort

# ========================================================
# 1. SETUP & CONFIGURATION 
# ========================================================
app = Flask(__name__)

# Create logs directory if it doesn't exist
if not os.path.exists('logs'):
    os.makedirs('logs')

# Configure Logging: All alerts go to 'logs/security.log' 
logging.basicConfig(
    filename='logs/security.log',
    level=logging.WARNING, # Only log warnings (attacks)
    format='%(asctime)s - %(message)s'
)

# Global dictionary to track IP request frequency for Rate Limiting 
ip_monitor = {}

# ========================================================
# 2. RULE ENGINE (ATTACK SIGNATURES) 
# ========================================================
# In a real scenario, load this from 'rules.json'. 
# For this full code demo, we define them here to avoid file errors.
RULES = {
    "sql_injection": [
        r"union\s+select", 
        r"or\s+1=1", 
        r"drop\s+table", 
        r"--"
    ],
    "xss_attack": [
        r"<script>", 
        r"javascript:", 
        r"onerror="
    ],
    "directory_traversal": [
        r"\.\./", 
        r"/etc/passwd", 
        r"windows/system32"
    ],
    "command_injection": [
        r";\s*ls", 
        r"&&\s*whoami", 
        r"\|\s*cat"
    ]
}

# ========================================================
# 3. CORE SECURITY FUNCTIONS 
# ========================================================

def check_rate_limit(ip_address, limit=10, window=60):
    """
    Tracks requests per IP. Returns True if IP is blocked.
    Concept: Traffic Monitoring 
    """
    current_time = time.time()
    
    # Initialize list for new IPs
    if ip_address not in ip_monitor:
        ip_monitor[ip_address] = []

    # Filter out requests older than the time window (60 seconds)
    ip_monitor[ip_address] = [t for t in ip_monitor[ip_address] if current_time - t < window]

    # Add current request timestamp
    ip_monitor[ip_address].append(current_time)

    # Check if threshold is exceeded
    if len(ip_monitor[ip_address]) > limit:
        return True
    return False

def inspect_request(request_data):
    """
    Scans data against regex rules. Returns attack name if found.
    Concept: Rule-Based Detection 
    """
    for attack_type, patterns in RULES.items():
        for pattern in patterns:
            # Regex search (ignore case) for attack signatures
            if re.search(pattern, request_data, re.IGNORECASE):
                return attack_type
    return None

# ========================================================
# 4. WAF MIDDLEWARE (The "Shield") 
# ========================================================
@app.before_request
def sentinel_shield():
    """
    This function runs BEFORE every single request reaches the server.
    """
    client_ip = request.remote_addr
    
    # --- Step A: Check Rate Limiting ---
    if check_rate_limit(client_ip):
        log_msg = f"BLOCKED: Rate Limit Exceeded - IP: {client_ip}"
        print(log_msg) # Print to console
        logging.warning(log_msg) # Write to file
        return "<h1>429 Too Many Requests</h1><p>Slow down! You are being rate limited.</p>", 429

    # --- Step B: Inspect Content ---
    # Combine URL parameters, Form data, and Headers into one string to scan
    # 
    full_payload = str(request.args) + str(request.form) + str(request.headers)
    
    attack_found = inspect_request(full_payload)

    if attack_found:
        # --- Step C: Log & Block ---
        log_msg = f"DETECTED: {attack_found.upper()} from IP: {client_ip}"
        print(f"\033[91m{log_msg}\033[0m") # Print in Red for visibility
        logging.warning(log_msg) # Write to log file
        
        # Return a 403 Forbidden response 
        return f"<h1>403 Forbidden</h1><p>SentinelShield Firewall blocked this request.</p><p>Reason: {attack_found}</p>", 403

# ========================================================
# 5. ROUTES (User Interface)
# ========================================================

@app.route('/')
def home():
    return """
    <div style="text-align:center; padding: 50px;">
        <h1>🛡️ SentinelShield Protected Server</h1>
        <p>This is a normal web page protected by your WAF.</p>
        <hr>
        <h3>Test Attacks:</h3>
        <p><a href="/?search=' OR 1=1">Test SQL Injection</a></p>
        <p><a href="/?q=<script>alert(1)</script>">Test XSS</a></p>
        <p><a href="/dashboard">View Security Dashboard</a></p>
    </div>
    """

@app.route('/dashboard')
def dashboard():
    """
    Simple Dashboard to view logs and stats.
    Concept: Dashboard Interpretation 
    """
    # Read the log file
    logs = []
    if os.path.exists('logs/security.log'):
        with open('logs/security.log', 'r') as f:
            # Read last 20 lines
            logs = f.readlines()[::-1][:20] 

    # HTML for the Dashboard (embedded for simplicity)
    html_template = """
    <html>
    <head><title>SentinelShield Dashboard</title>
    <style>
        body { font-family: sans-serif; padding: 20px; background: #f4f4f4; }
        table { width: 100%; border-collapse: collapse; background: white; }
        th, td { padding: 12px; border: 1px solid #ddd; text-align: left; }
        th { background-color: #333; color: white; }
        .alert { color: red; font-weight: bold; }
    </style>
    </head>
    <body>
        <h1>📊 SentinelShield Live Dashboard</h1>
        <p>Real-time view of blocked attacks.</p>
        <table>
            <tr>
                <th>Timestamp & Event</th>
            </tr>
            {% for log in logs %}
            <tr>
                <td class="alert">{{ log }}</td>
            </tr>
            {% endfor %}
        </table>
        <br>
        <a href="/">Back to Home</a>
    </body>
    </html>
    """
    return render_template_string(html_template, logs=logs)

# ========================================================
# 6. RUN THE APP
# ========================================================
if __name__ == '__main__':
    print("Starting SentinelShield WAF...")
    print("Logs are being saved to /logs/security.log")
    app.run(debug=True, port=5000)