from datetime import datetime
import os
import socket
import struct
import time

STUN_HOST = "stun.sipnet.ru"
STUN_PORT = 3478
STUN_HOST = "stun.l.google.com"
STUN_PORT = 19302
# STUN_HOST = "stun.cloudflare.com"
# STUN_PORT = 3478

REQUEST_COUNT = 10
INTERVAL_SEC = 0.5
MAGIC_COOKIE = 0x2112A442


def build_stun_request():
	# Тип сообщения: Binding Request (0x0001), Длина тела: 0 (0x0000)
	msg_type = 0x0001
	msg_length = 0x0000
	transaction_id = os.urandom(12)
	header = struct.pack("!HHI12s", msg_type, msg_length, MAGIC_COOKIE, transaction_id)
	return header, transaction_id


def parse_stun_response(data, expected_tx_id):
	if len(data) < 20:
		raise ValueError("Ответ слишком короткий")

	msg_type, msg_length, magic_cookie, tx_id = struct.unpack("!HHI12s", data[:20])

	# 0x0101 — Binding Success Response
	if msg_type != 0x0101 or tx_id != expected_tx_id:
		raise ValueError("Некорректный заголовок или Transaction ID")

	pos = 20
	end = 20 + msg_length

	while pos + 4 <= end:
		attr_type, attr_len = struct.unpack("!HH", data[pos : pos + 4])
		attr_value = data[pos + 4 : pos + 4 + attr_len]

		# 0x0020 — XOR-MAPPED-ADDRESS (RFC 5389)
		if attr_type == 0x0020 and attr_len >= 8:
			family = attr_value[1]
			if family == 0x01:  # IPv4
				xor_port, xor_ip = struct.unpack("!HI", attr_value[2:8])
				port = xor_port ^ (MAGIC_COOKIE >> 16)
				ip_int = xor_ip ^ MAGIC_COOKIE
				ip = socket.inet_ntoa(struct.pack("!I", ip_int))
				return ip, port

		# 0x0001 — MAPPED-ADDRESS (RFC 3489, запасной вариант)
		elif attr_type == 0x0001 and attr_len >= 8:
			family = attr_value[1]
			if family == 0x01:  # IPv4
				port, ip_int = struct.unpack("!HI", attr_value[2:8])
				ip = socket.inet_ntoa(struct.pack("!I", ip_int))
				return ip, port

		# Выравнивание атрибутов по границе 4 байт
		pos += 4 + ((attr_len + 3) & ~3)

	raise ValueError("Адрес не найден в атрибутах STUN-ответа")


def main():
	# Создаем один UDP-сокет для всех запросов
	sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
	sock.settimeout(2.0)

	try:
		server_ip = socket.gethostbyname(STUN_HOST)
		print(f"Отправка {REQUEST_COUNT} запросов к {STUN_HOST} ({server_ip}:{STUN_PORT})...\n")

		for i in range(1, REQUEST_COUNT + 1):
			req_packet, tx_id = build_stun_request()
			
			try:
				sock.sendto(req_packet, (server_ip, STUN_PORT))
				response, _ = sock.recvfrom(1024)
				
				# Фиксируем время получения ответа с точностью до миллисекунд
				now = datetime.now().strftime("%H:%M:%S.%f")[:-3]
				ext_ip, ext_port = parse_stun_response(response, tx_id)
				print(f"[{i:02d}] {now} -> {ext_ip}:{ext_port}")
				
			except socket.timeout:
				now = datetime.now().strftime("%H:%M:%S.%f")[:-3]
				print(f"[{i:02d}] {now} -> Таймаут ожидания ответа")
			except Exception as e:
				now = datetime.now().strftime("%H:%M:%S.%f")[:-3]
				print(f"[{i:02d}] {now} -> Ошибка: {e}")

			if i < REQUEST_COUNT:
				time.sleep(INTERVAL_SEC)
	finally:
		sock.close()


if __name__ == "__main__":
	main()
