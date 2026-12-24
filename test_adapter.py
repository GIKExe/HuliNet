import socket
import sys

BIND_IP = "0.0.0.0"   # адрес вашего Wintun-адаптера
TARGET_IP = "10.11.12.14" # любой другой адрес из подсети 10.0.0.0/8
TARGET_PORT = 9999

def main() -> None:
	text = " ".join(sys.argv[1:]) if len(sys.argv) > 1 else "Hello from Python via Wintun!"
	payload = text.encode("ascii")

	with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
		# Привязываемся к IP адаптера, чтобы Windows выбрала именно его
		sock.bind((BIND_IP, 0))
		sent = sock.sendto(payload, (TARGET_IP, TARGET_PORT))
		print(f"Отправлено {sent} байт: {BIND_IP} -> {TARGET_IP}:{TARGET_PORT} | {text!r}")

if __name__ == "__main__":
	main()
