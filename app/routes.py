from flask import Blueprint, render_template, request

from app.core.subnetting import calculate_subnet
from app.core.ping_tool import ping_host
from app.core.port_scanner import scan_common_ports
from app.core.inventory import load_devices

main = Blueprint("main", __name__)

@main.route("/")
def dashboard():
    devices = load_devices()
    return render_template("index.html", devices=devices)

@main.route("/subnet", methods=["GET", "POST"])
def subnet():
    result = None
    error = None

    if request.method == "POST":
        cidr = request.form.get("cidr", "").strip()
        try:
            result = calculate_subnet(cidr)
        except ValueError as exc:
            error = str(exc)

    return render_template("subnet.html", result=result, error=error)

@main.route("/ping", methods=["GET", "POST"])
def ping():
    result = None

    if request.method == "POST":
        host = request.form.get("host", "").strip()
        result = ping_host(host)

    return render_template("ping.html", result=result)

@main.route("/ports", methods=["GET", "POST"])
def ports():
    result = None

    if request.method == "POST":
        host = request.form.get("host", "").strip()
        result = scan_common_ports(host)

    return render_template("ports.html", result=result)
