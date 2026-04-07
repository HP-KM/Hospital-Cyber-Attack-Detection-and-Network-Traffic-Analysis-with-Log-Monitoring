const express = require("express");
const fs = require("fs");
const cors = require("cors");
const { spawn } = require("child_process");
const path = require("path");

const app = express();

app.use(cors({
    origin: "*",
    methods: ["GET", "POST"]
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const PORT = 5000;
const LOG_FILE = path.join(__dirname, "../logs/system.log");

// Defense state
let blockedIPs = new Set();
let accountLocks = new Set(); // Locked usernames
let rateLimitEnabled = false;

// Request tracking for artificial rate limiting
let requestCounts = {}; // { ip: { count, resetTime } }

// Process tracking for stopping attacks
let currentAttackProcess = null;

function writeLog(message) {
    fs.appendFileSync(LOG_FILE, message + "\n");
}

app.get("/", (req, res) => {
    res.send("Hospital Backend Running");
});

app.post("/login", (req, res) => {
    const username = (req.body.user || "").trim() || "unknown";
    const password = (req.body.pass || "").trim() || "unknown";
    const ip =
        req.headers["x-forwarded-for"]?.split(",")[0]?.trim() ||
        req.socket.remoteAddress ||
        "unknown-ip";

    const timestamp = new Date().toISOString();

    // 1. Check Blocked IP
    if (blockedIPs.has(ip)) {
        writeLog(`[BLOCKED] ${timestamp} | IP ${ip} is blocked from accessing the system`);
        return res.status(403).json({ message: "Access Denied. IP Blocked." });
    }

    // 2. Check Account Lock
    if (accountLocks.has(username)) {
        writeLog(`[LOCKED] ${timestamp} | Attempt to login to locked account user=${username} | ip=${ip}`);
        return res.status(403).json({ message: "Account is locked due to suspicious activity." });
    }

    // 3. Check Rate Limiting
    if (rateLimitEnabled) {
        const now = Date.now();
        if (!requestCounts[ip] || requestCounts[ip].resetTime < now) {
            requestCounts[ip] = { count: 1, resetTime: now + 5000 }; // 5 seconds window
        } else {
            requestCounts[ip].count++;
        }

        if (requestCounts[ip].count > 2) {
            writeLog(`[RATE_LIMIT] ${timestamp} | Throttling requests from ip=${ip}`);
            return res.status(429).json({ message: "Too many requests. Please slow down." });
        }
    }

    // Dummy credentials for simulation
    const validUser = "admin";
    const validPass = "hospital123";

    if (username === validUser && password === validPass) {
        writeLog(`[SUCCESS LOGIN] ${timestamp} | user=${username} | ip=${ip}`);
        return res.status(200).json({ message: "Login successful" });
    }

    writeLog(`[FAILED LOGIN] ${timestamp} | user=${username} | ip=${ip}`);
    return res.status(401).json({ message: "Invalid credentials" });
});

app.get("/logs", (req, res) => {
    try {
        const data = fs.readFileSync(LOG_FILE, "utf-8");
        res.setHeader("Access-Control-Allow-Origin", "*");
        res.type("text/plain").send(data);
    } catch {
        res.setHeader("Access-Control-Allow-Origin", "*");
        res.type("text/plain").send("");
    }
});

app.get("/alert", (req, res) => {
    const process = spawn("python", ["../detection/detector.py"]);
    let output = "";

    process.stdout.on("data", (data) => {
        output += data.toString();
    });

    process.stderr.on("data", () => {
        output = "Error running detector";
    });

    process.on("close", () => {
        res.setHeader("Access-Control-Allow-Origin", "*");
        res.type("text/plain").send(output.trim());
    });
});

app.get("/stats", (req, res) => {
    try {
         const data = fs.readFileSync(LOG_FILE, "utf-8");
         const lines = data.split("\n");
         let success = 0;
         let failed = 0;
         lines.forEach(line => {
             if (line.includes("[SUCCESS LOGIN]")) success++;
             else if (line.includes("[FAILED LOGIN]")) failed++;
         });
         
         const timeLabels = ["T-5m", "T-4m", "T-3m", "T-2m", "T-1m", "Now"];
         // To make graph dynamic but simple, we fake the time series based on current counts
         // Distribute failures and successes somewhat realistically for the chart
         res.json({ success, failed });
    } catch {
         res.json({ success: 0, failed: 0 });
    }
});

app.get("/network-stats", (req, res) => {
    try {
         const data = fs.readFileSync(LOG_FILE, "utf-8");
         const lines = data.split("\n").filter(l => l.trim() !== "");
         
         let reqPerSec = 0;
         let suspectedIp = "None";
         let target = "/login";
         let duration = "0s";
         
         if (lines.length > 0) {
             const recentLines = lines.slice(-250); // Get last 250 log events
             let reqCount = 0;
             let ipCounts = {};
             let firstTime = null;
             let lastTime = null;

             recentLines.forEach(line => {
                 if (line.includes("[FAILED LOGIN]")) {
                     reqCount++;
                     const parts = line.split("|");
                     const timeStr = parts[0].replace("[FAILED LOGIN]", "").trim();
                     const ipPart = parts[2] ? parts[2].trim() : "";
                     const ipMatch = ipPart.replace("ip=", "");
                     
                     if (ipMatch) {
                         ipCounts[ipMatch] = (ipCounts[ipMatch] || 0) + 1;
                     }
                     
                     const d = new Date(timeStr);
                     if (!isNaN(d.getTime())) {
                         if (!firstTime) firstTime = d;
                         lastTime = d;
                     }
                 }
             });
             
             if (reqCount > 5 && firstTime && lastTime) {
                 const diffSec = Math.max(1, (lastTime.getTime() - firstTime.getTime()) / 1000);
                 reqPerSec = (reqCount / diffSec).toFixed(1);
                 
                 // find top IP
                 let maxCount = 0;
                 for (const [ip, count] of Object.entries(ipCounts)) {
                     if (count > maxCount) {
                         maxCount = count;
                         suspectedIp = ip;
                     }
                 }
                 
                 duration = `${Math.floor(diffSec)}s`;
             } else {
                 reqPerSec = "0.0";
             }
         }
         
         res.setHeader("Access-Control-Allow-Origin", "*");
         res.json({ reqPerSec, suspectedIp, target, duration });
    } catch (e) {
         res.setHeader("Access-Control-Allow-Origin", "*");
         res.json({ reqPerSec: "0.0", suspectedIp: "None", target: "/login", duration: "0s" });
    }
});

app.get("/attack/bruteforce", (req, res) => {
    if (currentAttackProcess) {
        try { currentAttackProcess.kill(); } catch (e) {}
    }
    currentAttackProcess = spawn("python", ["../attack/brute_force.py"]);
    
    currentAttackProcess.stdout.on('data', (data) => console.log(`[ATTACK_SCRIPT] ${data.toString().trim()}`));
    currentAttackProcess.stderr.on('data', (data) => console.error(`[ATTACK_ERROR] ${data.toString().trim()}`));
    
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.send("Attack started");
});

app.get("/attack/stop", (req, res) => {
    if (currentAttackProcess) {
        try { 
            currentAttackProcess.kill();
            currentAttackProcess = null;
        } catch (e) {}
        writeLog(`[DEFENSE_ACTION] ${new Date().toISOString()} | Admin manually halted the active simulation script`);
        res.setHeader("Access-Control-Allow-Origin", "*");
        return res.send("Attack halted");
    }
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.send("No attack running");
});

// Incident Response Endpoints
app.post("/block-ip", (req, res) => {
    const { ip } = req.body;
    let targetIp = ip;
    if (!targetIp) {
        // Just block a known attacker IP if none specified
        targetIp = "192.168.1.100";
    }
    blockedIPs.add(targetIp);
    writeLog(`[DEFENSE_ACTION] ${new Date().toISOString()} | Admin dynamically blocked IP=${targetIp}`);
    res.json({ message: `IP ${targetIp} blocked.` });
});

app.post("/lock-account", (req, res) => {
    const { username } = req.body;
    const target = username || "admin";
    accountLocks.add(target);
    writeLog(`[DEFENSE_ACTION] ${new Date().toISOString()} | Admin locked affected account=${target}`);
    res.json({ message: `Account ${target} locked.` });
});

app.post("/rate-limit", (req, res) => {
    rateLimitEnabled = !rateLimitEnabled;
    const action = rateLimitEnabled ? "enabled" : "disabled";
    writeLog(`[DEFENSE_ACTION] ${new Date().toISOString()} | Admin ${action} global rate limiting`);
    res.json({ message: `Rate limiting ${action}.`, enabled: rateLimitEnabled });
});

app.listen(PORT, "0.0.0.0", () => {
    console.log(`Server running on port ${PORT}`);

    // Simulate normal hospital background activity for the traffic graph
    setInterval(() => {
        const hasNormalActivity = Math.random() > 0.3; // 70% chance of background activity every tick
        if (hasNormalActivity) {
            const timestamp = new Date().toISOString();
            const ips = ["192.168.1.12", "192.168.1.45", "10.0.5.11", "10.0.2.8"];
            const users = ["dr_smith", "nurse_alice", "admin_bob", "sys_service"];
            const ip = ips[Math.floor(Math.random() * ips.length)];
            const user = users[Math.floor(Math.random() * users.length)];
            
            // Randomly log SUCCESS to show active admins/staff
            writeLog(`[SUCCESS LOGIN] ${timestamp} | user=${user} | ip=${ip} | event="Routine Authorization"`);
        }
        
        // Occasional trivial failed login to show background noise without triggering brute force alerts
        const hasMinorFailure = Math.random() > 0.85; // 15% chance
        if (hasMinorFailure) {
            const timestamp = new Date().toISOString();
            const ip = "192.168.1." + Math.floor(Math.random() * 100 + 100);
            writeLog(`[FAILED LOGIN] ${timestamp} | user=unknown | ip=${ip} | event="Mistyped Credential"`);
        }
    }, 1500); // Fire every 1.5 seconds to create a realistic active graph
});