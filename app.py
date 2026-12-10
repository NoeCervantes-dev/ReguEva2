import ipaddress
import sqlite3
import subprocess
from flask import Flask, jsonify, request

app = Flask(__name__)

# Remediación 1: Consulta parametrizada (previene SQL Injection) y salida JSON (previene XSS)
@app.route("/usuario")
def obtener_usuario():
    username = request.args.get("username", "").strip()
    if not username:
        return jsonify({"error": "El parámetro 'username' es obligatorio"}), 400

    with sqlite3.connect("usuarios.db") as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
        filas = cursor.fetchall()

    return jsonify({"usuarios": filas}), 200

# Remediación 2: Validación estricta de IP y shell=False (previene Command Injection)
@app.route("/ping")
def hacer_ping():
    ip = request.args.get("ip", "").strip()
    try:
        ip_valida = str(ipaddress.ip_address(ip))
    except ValueError:
        return jsonify({"error": "Dirección IP inválida"}), 400

    try:
        resultado = subprocess.run(
            ["ping", "-c", "1", ip_valida],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return jsonify({
            "ip": ip_valida,
            "codigo_salida": resultado.returncode,
            "salida": resultado.stdout,
        }), 200
    except subprocess.TimeoutExpired:
        return jsonify({"error": "Tiempo de espera agotado"}), 504

if __name__ == "__main__":
    # Remediación 3: Desactivar modo depuración
    app.run(debug=False)
