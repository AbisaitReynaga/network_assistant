import logging
from telegram import Update
from telegram.ext import ApplicationBuilder, CommandHandler, ContextTypes
import nmap


# Configurar logging
logging.basicConfig(
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    level=logging.INFO
)

TOKEN = 'TOKEN_HERE'  # token de bot de Telegram

NETWORK = '192.168.1.0/24'
KNOWN_HOSTS_FILE = 'known_hosts.txt'

# --- Comandos Telegram ---

async def newhosts_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    chat_id = update.effective_chat.id
    nm = nmap.PortScanner()
    nm.scan(hosts=NETWORK, arguments='-sn')
    current_hosts = set([host for host in nm.all_hosts() if nm[host].state() == "up"])

    try:
        with open(KNOWN_HOSTS_FILE, 'r') as f:
            known_hosts = set(line.strip() for line in f)
    except FileNotFoundError:
        known_hosts = set()

    new_hosts = current_hosts - known_hosts
    if new_hosts:
        response = "Nuevos equipos conectados a la red:\n"
        for host in new_hosts:
            name = nm[host].hostname() or "Desconocido"
            response += f"- IP: {host}, Nombre: {name}\n"
    else:
        response = "No hay nuevos equipos conectados desde el último escaneo."

    with open(KNOWN_HOSTS_FILE, 'w') as f:
        for host in current_hosts:
            f.write(f"{host}\n")

    await context.bot.send_message(chat_id, response)


async def who_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    chat_id = update.effective_chat.id
    await context.bot.send_message(chat_id, "Escaneando la red local, por favor espera...")
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=NETWORK, arguments='-sn')
        hosts_list = [host for host in nm.all_hosts() if nm[host].state() == "up"]

        if not hosts_list:
            await context.bot.send_message(chat_id, "No se encontraron dispositivos conectados.")
            return

        response = "Dispositivos conectados:\n"
        for host in hosts_list:
            name = nm[host].hostname() or "Desconocido"
            response += f"- IP: {host}, Nombre: {name}\n"

        await context.bot.send_message(chat_id, response)
    except Exception as e:
        await context.bot.send_message(chat_id, f"Error al escanear la red: {e}")


async def ports_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    chat_id = update.effective_chat.id

    if len(context.args) == 0:
        await context.bot.send_message(chat_id, "Usa /ports <IP>")
        return

    ip = context.args[0]
    await context.bot.send_message(chat_id, f"Escaneando puertos abiertos en {ip}, espera...")

    nm = nmap.PortScanner()
    try:
        nm.scan(ip, arguments='-sS -Pn -T4')
    except Exception as e:
        await context.bot.send_message(chat_id, f"Error al escanear: {e}")
        return

    if ip not in nm.all_hosts():
        await context.bot.send_message(chat_id, f"No se encontró el host {ip} o no respondió.")
        return

    response = f"Puertos abiertos en {ip}:\n"
    for proto in nm[ip].all_protocols():
        for port in sorted(nm[ip][proto].keys()):
            state = nm[ip][proto][port]['state']
            service = nm[ip][proto][port]['name']
            response += f"- {port}/{proto}: {state} ({service})\n"

    await context.bot.send_message(chat_id, response)


async def osdetect_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    chat_id = update.effective_chat.id

    if len(context.args) == 0:
        await context.bot.send_message(chat_id, "Usa /osdetect <IP>")
        return

    ip = context.args[0]
    await context.bot.send_message(chat_id, f"Detectando sistema operativo de {ip}, espera...")

    nm = nmap.PortScanner()
    try:
        nm.scan(ip, arguments='-O')
    except Exception as e:
        await context.bot.send_message(chat_id, f"Error en escaneo OS: {e}")
        return

    if ip not in nm.all_hosts():
        await context.bot.send_message(chat_id, f"No se encontró el host {ip} o no respondió.")
        return

    osmatch = nm[ip]['osmatch']
    if not osmatch:
        await context.bot.send_message(chat_id, "No se pudo determinar el sistema operativo.")
        return

    response = f"Sistemas operativos detectados en {ip}:\n"
    for os in osmatch:
        response += f"- {os['name']} (Confianza: {os['accuracy']}%)\n"

    await context.bot.send_message(chat_id, response)


async def version_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    chat_id = update.effective_chat.id

    if len(context.args) == 0:
        await context.bot.send_message(chat_id, "Usa /version <IP>")
        return

    ip = context.args[0]
    await context.bot.send_message(chat_id, f"Detectando versiones de servicios en {ip}, espera...")

    nm = nmap.PortScanner()
    try:
        nm.scan(ip, arguments='-sV')
    except Exception as e:
        await context.bot.send_message(chat_id, f"Error en escaneo de versiones: {e}")
        return

    if ip not in nm.all_hosts():
        await context.bot.send_message(chat_id, f"No se encontró el host {ip} o no respondió.")
        return

    response = f"Servicios y versiones detectados en {ip}:\n"
    for proto in nm[ip].all_protocols():
        for port in sorted(nm[ip][proto].keys()):
            service = nm[ip][proto][port]
            response += f"- {port}/{proto}: {service['name']} {service.get('product','')} {service.get('version','')}\n"

    await context.bot.send_message(chat_id, response)


# --- Main ---

def main():
    app = ApplicationBuilder().token(TOKEN).build()

    # handlers
    app.add_handler(CommandHandler("who", who_command))
    app.add_handler(CommandHandler("ports", ports_command))
    app.add_handler(CommandHandler("newhosts", newhosts_command))
    app.add_handler(CommandHandler("osdetect", osdetect_command))
    app.add_handler(CommandHandler("version", version_command))

    print("Bot corriendo...")
    app.run_polling()

if __name__ == '__main__':
    main()
