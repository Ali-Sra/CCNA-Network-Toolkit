import platform
import subprocess

def ping_host(host: str) -> dict:
    if not host:
        return {
            "host": host,
            "status": "error",
            "message": "No host entered."
        }

    count_param = "-n" if platform.system().lower() == "windows" else "-c"

    command = ["ping", count_param, "2", host]

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=5
        )

        online = completed.returncode == 0

        return {
            "host": host,
            "status": "online" if online else "offline",
            "output": completed.stdout or completed.stderr
        }

    except subprocess.TimeoutExpired:
        return {
            "host": host,
            "status": "timeout",
            "output": "Ping command timed out."
        }
