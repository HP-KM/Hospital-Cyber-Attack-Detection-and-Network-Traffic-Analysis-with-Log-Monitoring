from pathlib import Path
from datetime import datetime, timezone

log_file = Path("../logs/system.log")

if not log_file.exists():
    print("System Normal")
    raise SystemExit

logs = [line for line in log_file.read_text().splitlines() if line.strip()]
recent_logs = logs[-150:]

failed_logs = []
rate_limits = 0

for line in recent_logs:
    if "[FAILED LOGIN]" in line:
        try:
            time_str = line.split("|")[0].replace("[FAILED LOGIN]", "").strip()
            failed_logs.append(datetime.fromisoformat(time_str.replace("Z", "+00:00")))
        except Exception:
            failed_logs.append(datetime.now(timezone.utc))
    elif "[RATE_LIMIT]" in line:
        try:
            time_str = line.split("|")[0].replace("[RATE_LIMIT]", "").strip()
            rl_time = datetime.fromisoformat(time_str.replace("Z", "+00:00"))
            if (datetime.now(timezone.utc) - rl_time).total_seconds() < 10:
                rate_limits += 1
        except Exception:
            pass

is_attack = False

if len(failed_logs) > 15:
    # Check if the last 15 failures happened within 30 seconds
    time_diff = (failed_logs[-1] - failed_logs[-15]).total_seconds()
    
    # Check if the attack is actively happening (within the last 10 seconds)
    time_since_last = (datetime.now(timezone.utc) - failed_logs[-1]).total_seconds()

    if time_diff < 30 and time_since_last < 10:
        is_attack = True

if is_attack:
    print("Brute Force Attack Detected")
elif rate_limits > 0:
    print("High Traffic Volume / Rate Limiting Active")
else:
    print("System Normal")