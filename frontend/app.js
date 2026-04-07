document.addEventListener('DOMContentLoaded', () => {
    const statusEl = document.getElementById('system-status');
    const logsViewer = document.getElementById('logs-viewer');
    const alertsList = document.getElementById('alerts-list');
    const triggerBtn = document.getElementById('trigger-attack-btn');
    const stopBtn = document.getElementById('stop-attack-btn');

    // Defense buttons
    const btnBlockIp = document.getElementById('btn-block-ip');
    const btnLockAccount = document.getElementById('btn-lock-account');
    const btnRateLimit = document.getElementById('btn-rate-limit');

    const API_BASE = 'http://127.0.0.1:5000';

    const nwRateEl = document.getElementById('nw-rate');
    const nwIpEl = document.getElementById('nw-ip');
    const nwTargetEl = document.getElementById('nw-target');
    const nwDurationEl = document.getElementById('nw-duration');
    // Chart
    const ctx = document.getElementById('authChart').getContext('2d');
    const authChart = new Chart(ctx, {
        type: 'line',
        data: {
            labels: [], // Time labels
            datasets: [
                {
                    label: 'System Traffic',
                    data: [],
                    borderColor: '#10b981',
                    backgroundColor: 'rgba(16, 185, 129, 0.1)',
                    borderWidth: 2,
                    fill: true,
                    tension: 0.4,
                    pointBackgroundColor: ctx => ctx.raw > 0 ? '#ef4444' : '#10b981',
                    pointBorderColor: ctx => ctx.raw > 0 ? '#ef4444' : '#10b981',
                    segment: {
                        borderColor: ctx => ctx.p1.raw > 0 ? '#ef4444' : '#10b981',
                        backgroundColor: ctx => ctx.p1.raw > 0 ? 'rgba(239, 68, 68, 0.2)' : 'rgba(16, 185, 129, 0.1)'
                    }
                },
                {
                    label: 'Anomalous/Attack Traffic',
                    data: [],
                    borderColor: '#ef4444',
                    backgroundColor: 'rgba(239, 68, 68, 0.2)',
                    borderWidth: 2,
                    fill: true
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            animation: {
                duration: 0 // turn off animation for real-time updates to reduce stuttering
            },
            scales: {
                y: {
                    beginAtZero: true,
                    grid: { color: 'rgba(255, 255, 255, 0.05)' },
                    ticks: { color: '#94a3b8' }
                },
                x: {
                    grid: { color: 'rgba(255, 255, 255, 0.05)' },
                    ticks: { color: '#94a3b8' }
                }
            },
            plugins: {
                legend: { labels: { color: '#f0f2f5' } }
            }
        }
    });

    const updateStatus = (statusMessage, isDanger) => {
        if (isDanger) {
            statusEl.textContent = `Status: ${statusMessage}`;
            statusEl.className = 'status-attack';
        } else {
            statusEl.textContent = `Status: ${statusMessage}`;
            statusEl.className = 'status-normal';
        }
        
        btnBlockIp.disabled = !isDanger;
        btnLockAccount.disabled = !isDanger;
        btnRateLimit.disabled = !isDanger;
    };

    let prevLogsCount = 0;
    const fetchLogs = async () => {
        try {
            const response = await fetch(`${API_BASE}/logs`, { method: "GET", mode: "cors" });
            if (!response.ok) throw new Error("Bad response");
            const logs = await response.text();

            if (logs && logs.trim()) {
                const isScrolledToBottom = Math.abs(logsViewer.scrollHeight - logsViewer.clientHeight - logsViewer.scrollTop) <= 50;
                const prevScrollTop = logsViewer.scrollTop;
                
                logsViewer.textContent = logs;
                
                if (isScrolledToBottom) {
                    logsViewer.scrollTop = logsViewer.scrollHeight;
                } else {
                    logsViewer.scrollTop = prevScrollTop;
                }
            } else {
                logsViewer.textContent = "No log data available.";
            }
        } catch (err) {
            logsViewer.textContent = `[ERROR] Cannot reach backend\\n${err.message}`;
        }
    };

    let previousAlert = "";
    const fetchAlerts = async () => {
        try {
            const response = await fetch(`${API_BASE}/alert`, { method: "GET", mode: "cors" });
            if (!response.ok) throw new Error("Bad response");
            const text = await response.text();

            if (text !== previousAlert) {
                const li = document.createElement("li");

                if (text.includes("Detected") || text.includes("High Traffic")) {
                    li.innerHTML = `<strong>ALERT:</strong> ${text} <div class="alert-time">${new Date().toLocaleTimeString()}</div>`;
                    li.style.color = "#f87171";
                    updateStatus("Under Attack", true);
                } else if (text.includes("Normal")) {
                    li.innerHTML = `<strong>UPDATE:</strong> System Normal <div class="alert-time">${new Date().toLocaleTimeString()}</div>`;
                    li.classList.add("alert-normal");
                    li.style.color = "#10b981";
                    updateStatus("Normal", false);
                }

                if (alertsList.children.length > 20) {
                    alertsList.removeChild(alertsList.lastChild);
                }
                alertsList.insertBefore(li, alertsList.firstChild);
                previousAlert = text;
            }
        } catch (err) {
            updateStatus("Backend down", false);
        }
    };

    const fetchNetworkStats = async () => {
        try {
            const response = await fetch(`${API_BASE}/network-stats`, { mode: 'cors' });
            if (!response.ok) return;
            const data = await response.json();
            
            nwRateEl.textContent = data.reqPerSec || "0.0";
            nwIpEl.textContent = data.suspectedIp || "None";
            nwTargetEl.textContent = data.target || "/login";
            nwDurationEl.textContent = data.duration || "0s";
            
            if (data.reqPerSec && parseFloat(data.reqPerSec) > 0) {
                nwRateEl.style.textShadow = "0 0 8px #ef4444";
                nwRateEl.style.color = "#fca5a5";
            } else {
                nwRateEl.style.textShadow = "none";
                nwRateEl.style.color = "#f87171";
            }
        } catch (err) { }
    };

    let maxDataPoints = 30;
    let successDataHistory = [];
    let failedDataHistory = [];
    let timeLabelsHistory = [];
    let lastSuccess = 0;
    let lastFailed = 0;

    const fetchStats = async () => {
        try {
            const response = await fetch(`${API_BASE}/stats`);
            const data = await response.json();

            const timeLabel = new Date().toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });

            if (typeof isFirstStatFetch === 'undefined') {
                window.isFirstStatFetch = false;
                lastSuccess = data.success;
                lastFailed = data.failed;
                return;
            }

            // We calculate delta from last fetch to show "requests per interval"
            const currentSuccessDelta = Math.max(0, data.success - lastSuccess);
            const currentFailedDelta = Math.max(0, data.failed - lastFailed);

            lastSuccess = data.success;
            lastFailed = data.failed;

            timeLabelsHistory.push(timeLabel);
            successDataHistory.push(currentSuccessDelta);
            failedDataHistory.push(currentFailedDelta);

            if (timeLabelsHistory.length > maxDataPoints) {
                timeLabelsHistory.shift();
                successDataHistory.shift();
                failedDataHistory.shift();
            }

            authChart.data.labels = timeLabelsHistory;
            
            let combinedData = [];
            for (let i = 0; i < timeLabelsHistory.length; i++) {
                combinedData.push(Math.max(successDataHistory[i], failedDataHistory[i]));
            }
            authChart.data.datasets[0].data = combinedData;

            authChart.update();

        } catch (err) {
            console.error(err);
        }
    };

    stopBtn.disabled = true; // Initialize state
    btnBlockIp.disabled = true;
    btnLockAccount.disabled = true;
    btnRateLimit.disabled = true;
    
    triggerBtn.addEventListener("click", async () => {
        try {
            triggerBtn.disabled = true;
            stopBtn.disabled = false;
            triggerBtn.textContent = "Attack Active...";

            await fetch(`${API_BASE}/attack/bruteforce`, { method: "GET", mode: "cors" });
        } catch (err) {
            alert("Attack trigger failed");
            triggerBtn.disabled = false;
            stopBtn.disabled = true;
            triggerBtn.textContent = "Trigger Brute Force Attack";
        }
    });

    stopBtn.addEventListener("click", async () => {
        try {
            stopBtn.disabled = true;
            await fetch(`${API_BASE}/attack/stop`, { method: "GET", mode: "cors" });
            triggerBtn.disabled = false;
            triggerBtn.textContent = "Trigger Brute Force Attack";
        } catch (err) { 
            stopBtn.disabled = false;
        }
    });

    btnBlockIp.addEventListener("click", async () => {
        try {
            const currentIp = nwIpEl.textContent === "None" ? "" : nwIpEl.textContent;
            await fetch(`${API_BASE}/block-ip`, { 
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ ip: currentIp })
            });
            btnBlockIp.classList.add("active-defense");
            btnBlockIp.textContent = "IP Blocked ✅";
            setTimeout(() => {
                btnBlockIp.classList.remove("active-defense");
                btnBlockIp.textContent = "Block Attacker IP";
            }, 3000);
        } catch (err) { }
    });

    btnLockAccount.addEventListener("click", async () => {
        try {
            await fetch(`${API_BASE}/lock-account`, { method: "POST" });
            btnLockAccount.classList.add("active-defense");
            btnLockAccount.textContent = "Account Locked ✅";
            setTimeout(() => {
                btnLockAccount.classList.remove("active-defense");
                btnLockAccount.textContent = "Lock Admin Account";
            }, 3000);
        } catch (err) { }
    });

    btnRateLimit.addEventListener("click", async () => {
        try {
            const response = await fetch(`${API_BASE}/rate-limit`, { method: "POST" });
            const data = await response.json();
            if (data.enabled) {
                btnRateLimit.classList.add("active-defense");
                btnRateLimit.textContent = "Rate Limiting: ON";
            } else {
                btnRateLimit.classList.remove("active-defense");
                btnRateLimit.textContent = "Enable Rate Limiting";
            }
        } catch (err) { }
    });

    fetchLogs();
    setInterval(fetchLogs, 1000);
    setInterval(fetchAlerts, 1000);
    setInterval(fetchStats, 1000);
    setInterval(fetchNetworkStats, 1000);
});