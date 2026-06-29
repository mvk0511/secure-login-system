import sqlite3
import bcrypt
import random
import time
import os
import smtplib
from email.mime.text import MIMEText
from flask import Flask, request, jsonify, session, send_file

app = Flask(__name__)
# Secret key is REQUIRED for Flask sessions to securely sign cookies
app.secret_key = 'super-secret-cyber-intern-key-change-in-production'

# --- 1. DATABASE SETUP (SQL INJECTION PREVENTION) ---
def init_db():
    """Initialize the SQLite Database for user management."""
    conn = sqlite3.connect('secure_auth.db')
    cursor = conn.cursor()
    # Create users table. 
    # Added email, current_otp, and otp_expiry for email-based 2FA.
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            is_2fa_enabled BOOLEAN DEFAULT 0,
            current_otp TEXT,
            otp_expiry REAL
        )
    ''')
    conn.commit()
    conn.close()

def send_otp_email(email, otp):
    """
    Sends a real OTP to the user's email using Gmail SMTP.
    Requires MAIL_USERNAME and MAIL_PASSWORD environment variables.
    """
    sender_email = os.environ.get('MAIL_USERNAME')
    sender_password = os.environ.get('MAIL_PASSWORD')
    
    if sender_email and sender_password:
        try:
            msg = MIMEText(f"Your 6-digit verification code is: {otp}\n\nThis code will expire in 5 minutes.")
            msg['Subject'] = 'Your Secure Login OTP'
            msg['From'] = f"SecureAuth IAM <{sender_email}>"
            msg['To'] = email
            
            with smtplib.SMTP_SSL('smtp.gmail.com', 465) as server:
                server.login(sender_email, sender_password)
                server.send_message(msg)
            print(f"📧 REAL EMAIL DISPATCHED to {email}")
        except Exception as e:
            print(f"❌ Failed to send email: {e}")
            print(f"Fallback Mock OTP: {otp}")
    else:
        print(f"\n{'='*50}")
        print(f"📧 MOCK EMAIL DISPATCHED (Set MAIL_USERNAME/PASSWORD for real emails)")
        print(f"To: {email}")
        print(f"Subject: Your Secure Login OTP")
        print(f"Body: Your 6-digit verification code is: {otp}")
        print(f"This code will expire in 5 minutes.")
        print(f"{'='*50}\n")

# --- 2. AUTHENTICATION ROUTES ---

@app.route('/')
def home():
    """Serves the frontend interface."""
    return send_file('index.html')

@app.route('/api/register', methods=['POST'])
def register():
    """Handles secure user registration."""
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    enable_2fa = data.get('enable_2fa', False)

    # Basic Input Validation
    if not username or not email or not password or len(password) < 8:
        return jsonify({'error': 'Username, email required. Password must be 8+ characters.'}), 400

    # Hash the password using Bcrypt
    salt = bcrypt.gensalt()
    password_hash = bcrypt.hashpw(password.encode('utf-8'), salt)

    try:
        conn = sqlite3.connect('secure_auth.db')
        cursor = conn.cursor()
        
        # PARAMETERIZED QUERY completely prevents SQL Injection!
        cursor.execute(
            'INSERT INTO users (username, email, password_hash, is_2fa_enabled) VALUES (?, ?, ?, ?)',
            (username, email, password_hash, 1 if enable_2fa else 0)
        )
        conn.commit()
        conn.close()

        return jsonify({'message': 'Registration successful! You can now log in.'})
    
    except sqlite3.IntegrityError:
        return jsonify({'error': 'Username already exists.'}), 409

@app.route('/api/login', methods=['POST'])
def login():
    """Handles initial login and verifies password hash."""
    data = request.get_json()
    username = data.get('username')
    password = data.get('password')

    conn = sqlite3.connect('secure_auth.db')
    cursor = conn.cursor()
    cursor.execute('SELECT id, username, password_hash, is_2fa_enabled, email FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()
    
    # Verify user exists and Bcrypt password hash matches
    if user and bcrypt.checkpw(password.encode('utf-8'), user[2]):
        user_id = user[0]
        is_2fa_enabled = user[3]
        email = user[4]

        if is_2fa_enabled:
            # Generate a 6-digit OTP
            otp = str(random.randint(100000, 999999))
            expiry = time.time() + 300  # Expires in 5 minutes

            # Store OTP in database
            cursor.execute('UPDATE users SET current_otp = ?, otp_expiry = ? WHERE id = ?', (otp, expiry, user_id))
            conn.commit()
            
            # Send the mocked email
            send_otp_email(email, otp)
            
            conn.close()
            
            # Create a temporary pre-auth session
            session['pre_auth_user'] = user_id
            return jsonify({'status': '2fa_required', 'message': f'OTP sent to {email}'})
        else:
            # Standard login success
            conn.close()
            session['user_id'] = user_id
            session['username'] = user[1]
            return jsonify({'status': 'success'})
    else:
        conn.close()
        return jsonify({'error': 'Invalid username or password.'}), 401

@app.route('/api/verify-2fa', methods=['POST'])
def verify_2fa():
    """Verifies the 6-digit OTP code sent via Email/Mobile."""
    if 'pre_auth_user' not in session:
        return jsonify({'error': 'Unauthorized flow.'}), 401

    data = request.get_json()
    code = data.get('code')
    user_id = session['pre_auth_user']

    conn = sqlite3.connect('secure_auth.db')
    cursor = conn.cursor()
    cursor.execute('SELECT username, current_otp, otp_expiry FROM users WHERE id = ?', (user_id,))
    user = cursor.fetchone()

    if user:
        username = user[0]
        db_code = user[1]
        expiry = user[2]
        
        # Verify the OTP matches and is not expired
        if db_code == code:
            if time.time() <= expiry:
                # Clear the OTP to prevent reuse
                cursor.execute('UPDATE users SET current_otp = NULL, otp_expiry = NULL WHERE id = ?', (user_id,))
                conn.commit()
                conn.close()

                # Upgrade pre-auth session to full session
                session.pop('pre_auth_user', None)
                session['user_id'] = user_id
                session['username'] = username
                return jsonify({'status': 'success'})
            else:
                conn.close()
                return jsonify({'error': 'OTP has expired. Please log in again.'}), 401
        
    conn.close()
    return jsonify({'error': 'Invalid 2FA code.'}), 401

@app.route('/api/status', methods=['GET'])
def check_status():
    """Checks if the user has an active session."""
    if 'user_id' in session:
        return jsonify({'logged_in': True, 'username': session.get('username')})
    return jsonify({'logged_in': False})

@app.route('/api/logout', methods=['POST'])
def logout():
    """Clears the secure session."""
    session.clear()
    return jsonify({'message': 'Logged out successfully.'})

if __name__ == '__main__':
    print("Initializing Secure Auth Database...")
    init_db()
    print("Starting Secure Flask Server...")
    app.run(debug=True, port=5000)