import os
import time
import json
import ssl
import socket
import datetime
import subprocess
from dotenv import load_dotenv
from twilio.rest import Client
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

load_dotenv()

DOMAINS = [
    "google.com",
    "httpforever.com"
]

CHECK_INTERVAL_SECONDS = 60
SSL_WARNING_DAYS = 1
ALERT_INTERVAL_SSL_WARNING = 4 * 3600
ALERT_INTERVAL_SSL_EXPIRED = 5 * 60
STATE_FILE = "monitor_state.json"

TWILIO_SID = os.getenv("TWILIO_ACC_SID")
TWILIO_TOKEN = os.getenv("TWILIO_ACC_TOKEN")
TWILIO_FROM = os.getenv("TWILIO_CALLER_NO")
receivers_str = os.getenv("TWILIO_RECEIVER_CALL_NOS", "[]")

try:
    TWILIO_TO_LIST = json.loads(receivers_str)
except json.JSONDecodeError:
    TWILIO_TO_LIST = []

twilio_client = None
if TWILIO_SID and TWILIO_TOKEN:
    try:
        twilio_client = Client(TWILIO_SID, TWILIO_TOKEN)
    except Exception as e:
        logger.error(f"Twilio init failed: {e}")

def get_ssl_expiry_date(hostname):
    ssl_date_fmt = r'%b %d %H:%M:%S %Y %Z'
    
    if hostname.startswith("https://"): hostname = hostname[8:]
    elif hostname.startswith("http://"): hostname = hostname[7:]
    if "/" in hostname: hostname = hostname.split("/")[0]

    # Try standard SSL check first
    try:
        context = ssl.create_default_context()
        conn = context.wrap_socket(socket.socket(socket.AF_INET), server_hostname=hostname)
        conn.settimeout(5.0)
        conn.connect((hostname, 443))
        ssl_info = conn.getpeercert()
        conn.close()
        return datetime.datetime.strptime(ssl_info['notAfter'], ssl_date_fmt)
    except ssl.SSLCertVerificationError:
        # Fallback to OpenSSL CLI for expired/invalid certs
        try:
            cmd = f"echo | openssl s_client -servername {hostname} -connect {hostname}:443 2>/dev/null | openssl x509 -noout -enddate"
            result = subprocess.check_output(cmd, shell=True).decode('utf-8').strip()
            if result.startswith("notAfter="):
                return datetime.datetime.strptime(result.split("=")[1], ssl_date_fmt)
        except Exception:
            return None
    except Exception as e:
        logger.error(f"SSL check error {hostname}: {e}")
        return None

def send_call_alert(message):
    if not twilio_client: return
    twiml_content = f"<Response><Say>{message}</Say></Response>"
    for receiver in TWILIO_TO_LIST:
        try:
            twilio_client.calls.create(twiml=twiml_content, to=receiver, from_=TWILIO_FROM)
            logger.info(f"Call sent to {receiver}")
        except Exception as e:
            logger.error(f"Call failed: {e}")

def load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, 'r') as f: return json.load(f)
        except: pass
    return {}

def save_state(state):
    try:
        with open(STATE_FILE, 'w') as f: json.dump(state, f, indent=2)
    except: pass

def main():
    logger.info(f"Monitoring SSL for: {DOMAINS}")
    state = load_state()

    while True:
        current_time = time.time()
        
        for domain in DOMAINS:
            if domain not in state: state[domain] = {"ssl_last_alert": 0}
            
            expiry_date = get_ssl_expiry_date(domain)
            if expiry_date:
                remaining = expiry_date - datetime.datetime.utcnow()
                days_remaining = remaining.total_seconds() / (3600 * 24)
                last_alert = state[domain].get("ssl_last_alert", 0)
                
                # Check expiry conditions
                if days_remaining < 0:
                    logger.critical(f"{domain} EXPIRED!")
                    if current_time - last_alert >= ALERT_INTERVAL_SSL_EXPIRED:
                        send_call_alert(f"Critical! SSL for {domain} expired!")
                        state[domain]["ssl_last_alert"] = current_time
                        save_state(state)
                elif days_remaining <= SSL_WARNING_DAYS:
                    logger.warning(f"{domain} expires soon")
                    if current_time - last_alert >= ALERT_INTERVAL_SSL_WARNING:
                        send_call_alert(f"Warning! SSL for {domain} expires in {int(days_remaining*24)} hours.")
                        state[domain]["ssl_last_alert"] = current_time
                        save_state(state)
            else:
                logger.error(f"Failed to get SSL info for {domain}")

        time.sleep(CHECK_INTERVAL_SECONDS)

if __name__ == "__main__":
    try: main()
    except KeyboardInterrupt: pass
