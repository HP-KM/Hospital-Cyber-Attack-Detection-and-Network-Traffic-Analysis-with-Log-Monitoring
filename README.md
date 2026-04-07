# Hospital Cyber Attack Detection and Network Traffic Analysis with Log Monitoring

This is a hands-on blue-team simulation built to show how a hospital-like environment can spot and respond to brute-force login attacks in real time.

The idea comes from the June 2025 cyberattack on Sant Parmanand Hospital and NKS Super Speciality Hospital in North Delhi. Reports said their servers were affected overnight on June 10-11, which forced staff to fall back to manual operations.

Inside this repository, you’ll find:
- A Node.js backend with a deliberately vulnerable authentication surface
- A Python script that simulates distributed brute-force traffic
- A Python detection engine that watches logs and raises alerts
- A simple SOC-style dashboard for monitoring and response actions

The project is meant to make attack behavior, detection signals, and incident response easier to understand before moving on to more production-ready systems.

## Why I built this

- It walks through the full flow of an attack: trigger, detect, respond.
- The moving parts are intentionally small, so the whole setup is easy to follow.
- It works well as a cybersecurity and full-stack portfolio demo.
- It can also serve as a starting point for SIEM, SOC, or secure-auth experiments.

## What it does

- Shows authentication activity and logs in close to real time.
- Simulates brute-force traffic with randomized attacker IPs from `X-Forwarded-For`.
- Reports one of three states:
  - `System Normal`
  - `High Traffic Volume / Rate Limiting Active`
  - `Brute Force Attack Detected`
- Lets you respond from the dashboard by:
  - Blocking an attacker IP
  - Locking an account
  - Turning rate limiting on or off
- Displays a graph for authentication activity and a panel for network behavior.

## Project structure

```text
hospital-cyber/
|- attack/
|  |- brute_force.py
|- backend/
|  |- package.json
|  |- server.js
|- detection/
|  |- detector.py
|- frontend/
|  |- app.js
|  |- dashboard.html
|  |- index.html
|  |- style.css
|- logs/
|- README.md
```

## Built with

- Backend: Node.js, Express, and CORS
- Detection and attack simulation: Python
- Frontend: Vanilla JavaScript and Chart.js
- Logging: Simple file-based logging in `logs/system.log`

## What you need

- Node.js 18 or newer
- Python 3.9 or newer
- `pip`

## Quick start

### 1) Clone the repository

```bash
git clone <your-repo-url>
cd hospital-cyber
```

### 2) Install the backend dependencies

```bash
cd backend
npm install
```

### 3) Install the Python dependency

From project root:

```bash
pip install requests
```

### 4) Start the backend API

From `backend/`:

```bash
node server.js
```

The backend runs at `http://127.0.0.1:5000`.

### 5) Open the frontend

Open `frontend/dashboard.html` in your browser.

If you want to start from the login screen instead, open `frontend/index.html` first.
From there, use "Switch to Admin Dashboard (Simulation)" to reach the monitoring and response view.

## Demo flow

1. Start the backend and open the dashboard.
2. Make sure the status starts at `Normal`.
3. Click `Trigger Brute Force Attack`.
4. Observe:
  - Failed login events climbing in the logs
  - Request rate rising in the network panel
  - The detector switching to an alert state
5. Try the response actions:
  - `Block Attacker IP`
  - `Lock Admin Account`
  - `Enable Rate Limiting`
6. Click `Halt Attack Instantly` to stop the simulation.

## API endpoints

- `POST /login` -> Simulated authentication target
- `GET /logs` -> Returns the raw `system.log` file
- `GET /alert` -> Runs the detector and returns the alert message
- `GET /stats` -> Shows authentication counters
- `GET /network-stats` -> Summarizes request rate and suspicious IPs
- `GET /attack/bruteforce` -> Starts the attack script
- `GET /attack/stop` -> Stops the active attack script
- `POST /block-ip` -> Blocks a chosen IP
- `POST /lock-account` -> Locks a target account
- `POST /rate-limit` -> Toggles backend rate limiting

## How detection works

The detector looks at recent log entries and raises a brute-force alert when failed logins stack up quickly enough in a short window.

The current heuristic is simple on purpose:
- More than 15 failed logins
- The last 15 failures happen within 30 seconds
- The most recent failure happened within the last 10 seconds

That keeps the implementation beginner-friendly while still producing realistic normal-to-attack transitions in the dashboard.

## Security note

This repository is meant for cybersecurity learning and controlled simulation only.

- Do not run these scripts against systems you do not own or have explicit permission to test.
- Do not expose this setup directly to the public internet.

## Where it could go next

- Add JWT auth and secure password hashing (`bcrypt`) for a more realistic auth flow.
- Replace file logs with a proper log pipeline, such as ELK or OpenSearch.
- Add account lockout based on failed attempts per user and IP.
- Add anomaly scoring with time-series baselines.
- Containerize the stack with Docker Compose for one-command startup.
- Add test coverage for detector thresholds and API behavior.

## How to contribute

Contributions are welcome.

1. Fork repository
2. Create a feature branch
3. Commit changes with clear messages
4. Open a pull request with a short demo note/screenshots

## License

This project is licensed under the MIT License. See the `LICENSE` file for details.
