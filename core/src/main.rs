mod link;
mod utils;
mod wintun;

use std::error::Error;
use std::io::{ErrorKind, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::link::Link;
use crate::wintun::Device as WintunDevice;

// Локальное время для меток лога: Windows API (Kernel32), без внешних зависимостей
#[repr(C)]
#[allow(dead_code)]
struct WinSystemTime {
	year: u16,
	month: u16,
	day_of_week: u16,
	day: u16,
	hour: u16,
	minute: u16,
	second: u16,
	millis: u16,
}

#[link(name = "Kernel32")]
unsafe extern "system" {
	fn GetLocalTime(time: *mut WinSystemTime);
}

// Метка времени «ЧЧ:ММ:СС.ммм» — префикс каждой строки лога
fn timestamp() -> String {
	let mut time: WinSystemTime = unsafe { std::mem::zeroed() };
	unsafe {
		GetLocalTime(&mut time);
	}
	format!("{:02}:{:02}:{:02}.{:03}", time.hour, time.minute, time.second, time.millis)
}

// Весь вывод лога печатаем с меткой времени
macro_rules! log {
	($($arg:tt)*) => {
		println!("[{}] {}", timestamp(), format!($($arg)*))
	};
}

macro_rules! log_err {
	($($arg:tt)*) => {
		eprintln!("[{}] {}", timestamp(), format!($($arg)*))
	};
}

const NICK_FILE: &str = "nick.txt";
const STUNS_PATH: &str = "stuns.txt";
// id своих анонсов, которые сейчас есть в чате (по одному в строке)
const ANN_FILE: &str = "ann.txt";
const TUN_NAME: &str = "hnet-tun";

// Адреса адаптеров вычисляются по хешу ника в зоне 10.0.0.0/8
const TUN_PREFIX: u8 = 8;

// Раз в 10 секунд шлём UDP-пакет в интернет, чтобы NAT не менял наш порт
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
const KEEPALIVE_TARGET: &str = "8.8.8.8:53";

// Ищем ник (b) в чате раз в 2 секунды
const SEARCH_INTERVAL: Duration = Duration::from_secs(2);

// Активная отправка пакетов при попытке подключения
const CONNECT_SEND_INTERVAL: Duration = Duration::from_millis(500);

// Если от (b) нет сообщений больше 10 секунд — пингуем его каждую секунду,
// а если больше 15 секунд — переподключаем соединение
const PING_AFTER_MS: u64 = 10_000;
const RECONNECT_AFTER_MS: u64 = 15_000;

// Периодичность вывода адресов во время установленного соединения
const STATUS_INTERVAL: Duration = Duration::from_secs(5);

fn main() {
	match run() {
		Ok(()) => {},
		Err(e) => log_err!("Ошибка: {e}"),
	}
}

fn run() -> Result<(), Box<dyn Error>> {
	// 1) Ник (a): берём из файла или спрашиваем и сохраняем
	let nick_a = match read_nick_file() {
		Some(nick) => {
			log!("Ник (a): {nick} (файл {NICK_FILE})");
			nick
		},
		None => {
			let nick = prompt_nick("Введите ваш ник (a) — от 4 до 16 символов: ");
			if let Err(e) = std::fs::write(NICK_FILE, &nick) {
				log_err!("Не удалось сохранить ник в {NICK_FILE}: {e}");
			}
			nick
		},
	};

	// 2) Ник (b) — спрашиваем при каждом запуске
	let nick_b = prompt_nick("Введите ник (b) пользователя, к которому подключаемся — от 4 до 16 символов: ");

	let tun_a = tun_ip(&nick_a);
	let tun_b = tun_ip(&nick_b);
	log!("Адрес адаптера (a): {tun_a}/{TUN_PREFIX}");
	log!("Адрес адаптера (b): {tun_b}/{TUN_PREFIX}");

	// Адаптер wintun создаётся один раз и переживает переподключения
	let tun = WintunDevice::new(TUN_NAME, tun_a, TUN_PREFIX)?;
	log!("Адаптер {TUN_NAME} создан с адресом {tun_a}");

	// Сокет и адрес (b) установленного соединения; wintun-поток
	// пересылает в него пакеты, пока соединение установлено
	let peer: Arc<Mutex<Option<(UdpSocket, SocketAddr)>>> = Arc::new(Mutex::new(None));
	let peer_for_tun = peer.clone();
	let tun_for_forwarder = tun.clone();
	thread::spawn(move || wintun_forwarder(tun_for_forwarder, peer_for_tun, tun_b));

	loop {
		// На каждую попытку подключения — новый сокет
		let socket = UdpSocket::bind("0.0.0.0:0")?;
		log!("UDP-сокет: {}", socket.local_addr()?);

		// Один раз спрашиваем у STUN свой публичный адрес
		let public = match find_public_addr(&socket) {
			Ok(public) => {
				log!("Публичный адрес: {public}");
				public
			},
			Err(e) => {
				log!("STUN не ответил: {e} — повторяем попытку");
				continue;
			},
		};

		// Оповещение в чат: "ник;ip:port"
		let ann_id = announce(&nick_a, public)?;

		// Удаляем прошлые анонсы по сохранённым id; в файле остаётся
		// новый анонс и те, которые не удалось удалить
		let mut ids = vec![ann_id];
		ids.extend(delete_announcements(read_ann_file()));
		write_ann_file(&ids);

		// Раз в 10 секунд шлём UDP-пакеты в интернет, чтобы наш порт не менялся
		let keepalive_shutdown = Arc::new(AtomicBool::new(false));
		let keepalive = spawn_keepalive(socket.try_clone()?, keepalive_shutdown.clone());

		// Параллельно ищем в чате ник (b) раз в 2 секунды
		let (tx, rx) = std::sync::mpsc::channel();
		let nick_for_search = nick_b.clone();
		thread::spawn(move || search_chat(nick_for_search, tx));

		let b_addr = match rx.recv() {
			Ok(addr) => addr,
			Err(_) => {
				stop(&keepalive_shutdown, keepalive);
				return Err("поиск (b) прерван".into());
			},
		};
		log!("Сообщение (b) найдено: {b_addr}");

		// Пытаемся подключиться: активная отправка пакетов 10-15 секунд.
		// Не получилось — пересоздаём сокет и повторяем процедуру
		if let Err(e) = connect_phase(&socket, b_addr) {
			log!("{e} — пересоздаём сокет и повторяем процедуру");
			stop(&keepalive_shutdown, keepalive);
			continue;
		}

		// Соединение установлено
		established(socket, &peer, nick_a.clone(), tun.clone(), tun_a, public, nick_b.clone(), tun_b, b_addr);
		log!("Переподключение...");
		stop(&keepalive_shutdown, keepalive);
	}
}

// Останавливаем поток и ждём его завершения
fn stop(shutdown: &AtomicBool, handle: JoinHandle<()>) {
	shutdown.store(true, Ordering::Relaxed);
	let _ = handle.join();
}

// Ник: от 4 до 16 символов, без пробелов и точки с запятой
fn validate_nick(nick: &str) -> Result<(), String> {
	let length = nick.chars().count();
	if !(4..=16).contains(&length) {
		return Err(format!("ник должен быть от 4 до 16 символов (получено {length})"));
	}
	if nick.contains(';') || nick.chars().any(char::is_whitespace) {
		return Err("ник не должен содержать пробелы и точку с запятой «;»".to_string());
	}
	Ok(())
}

fn prompt_nick(message: &str) -> String {
	loop {
		print!("{message}");
		let _ = std::io::stdout().flush();

		let mut input = String::new();
		match std::io::stdin().read_line(&mut input) {
			Ok(0) => {
				eprintln!("Ввод недоступен");
				std::process::exit(1);
			},
			Err(e) => {
				eprintln!("Ошибка чтения ввода: {e}");
				std::process::exit(1);
			},
			Ok(_) => {},
		}

		let nick = input.trim().to_string();
		match validate_nick(&nick) {
			Ok(()) => return nick,
			Err(e) => println!("Ошибка: {e}"),
		}
	}
}

// Читаем сохранённый ник (a); если файла нет или ник некорректен — None
fn read_nick_file() -> Option<String> {
	let nick = std::fs::read_to_string(NICK_FILE).ok()?.trim().to_string();
	validate_nick(&nick).ok()?;
	Some(nick)
}

// Адрес адаптера в зоне 10.0.0.0/8 по хешу ника (FNV-1a — детерминированный,
// один и тот же ник всегда даёт один и тот же адрес)
fn tun_ip(nick: &str) -> Ipv4Addr {
	let mut hash: u32 = 0x811C_9DC5;
	for byte in nick.as_bytes() {
		hash ^= u32::from(*byte);
		hash = hash.wrapping_mul(0x0100_0193);
	}
	Ipv4Addr::new(
		10,
		(hash & 0xFF) as u8,
		((hash >> 8) & 0xFF) as u8,
		((hash >> 16) & 0xFF) as u8,
	)
}

fn now_millis() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default()
		.as_millis() as u64
}

// Список STUN-серверов из файла; если файл пуст — сервер по умолчанию
fn stun_servers() -> Vec<String> {
	let stuns: Vec<String> = std::fs::read_to_string(STUNS_PATH)
		.unwrap_or_default()
		.lines()
		.map(str::trim)
		.filter(|line| {
			!line.is_empty()
				&& !line.starts_with('#')
				// после последней двоеточия должен быть числовой порт
				&& line.rsplit_once(':').is_some_and(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
		})
		.map(String::from)
		.collect();

	if stuns.is_empty() {
		return vec!["stun.l.google.com:19302".to_string()];
	}
	stuns
}

fn find_public_addr(socket: &UdpSocket) -> Result<SocketAddr, Box<dyn Error>> {
	let mut last_error = None;
	for server in stun_servers() {
		match stun_query(socket, &server) {
			Ok(addr) => return Ok(addr),
			Err(e) => {
				log!("STUN {server}: {e}");
				last_error = Some(e);
			},
		}
	}
	Err(last_error.unwrap_or_else(|| "список STUN-серверов пуст".into()))
}

// Один STUN-запрос (Binding Request) и разбор ответа (RFC 5389)
fn stun_query(socket: &UdpSocket, server: &str) -> Result<SocketAddr, Box<dyn Error>> {
	let mut tid = [0u8; 12];
	tid[..8].copy_from_slice(&now_millis().to_ne_bytes());
	tid[8..].copy_from_slice(&std::process::id().to_ne_bytes());

	let mut req = [0u8; 20];
	req[0..2].copy_from_slice(&[0x00, 0x01]);             // Binding Request
	req[2..4].copy_from_slice(&[0x00, 0x00]);             // без атрибутов
	req[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // magic cookie
	req[8..20].copy_from_slice(&tid);                    // transaction id

	socket.send_to(&req, server)?;

	socket.set_read_timeout(Some(Duration::from_secs(5)))?;
	let mut buf = [0u8; 1024];
	// На Windows истечение read-таймаута даёт 10060 (TimedOut),
	// на Unix — WouldBlock; в обоих случаях это «ответа нет»
	let n = match socket.recv(&mut buf) {
		Ok(n) => n,
		Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
			return Err("таймаут ожидания ответа STUN".into());
		},
		Err(e) => return Err(e.into()),
	};

	if n < 20 || buf[0] != 0x01 {
		return Err("некорректный ответ STUN".into());
	}
	let attr_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
	if n < 20 + attr_len {
		return Err("ответ STUN короче заявленной длины".into());
	}

	let attrs = &buf[20..20 + attr_len];
	let mut i = 0;
	while i + 4 <= attrs.len() {
		let attr_type = u16::from_be_bytes([attrs[i], attrs[i + 1]]);
		let len = u16::from_be_bytes([attrs[i + 2], attrs[i + 3]]) as usize;
		i += 4;
		if i + len > attrs.len() {
			break;
		}
		let value = &attrs[i..i + len];
		i += len;

		// 0x0001 — MAPPED-ADDRESS, 0x0020 — XOR-MAPPED-ADDRESS
		if attr_type != 0x0001 && attr_type != 0x0020 {
			continue;
		}

		let family = value[1]; // байт 0 — зарезервированный
		let addr_len = match family {
			0x01 => 4,  // IPv4
			0x02 => 16, // IPv6
			_ => continue,
		};
		if value.len() < 4 + addr_len {
			continue;
		}

		let mut port = u16::from_be_bytes([value[2], value[3]]);
		let mut addr = [0u8; 16];
		addr[..addr_len].copy_from_slice(&value[4..4 + addr_len]);

		// В XOR-MAPPED-ADDRESS адрес ксорится с magic cookie
		// (для IPv6 — с конкатенацией cookie и transaction id)
		if attr_type == 0x0020 {
			port ^= u16::from_be_bytes([req[4], req[5]]);
			let mut key = [0u8; 16];
			key[..4].copy_from_slice(&req[4..8]);
			key[4..].copy_from_slice(&tid);
			for (j, byte) in addr.iter_mut().enumerate() {
				*byte ^= key[j];
			}
		}

		let socket_addr = if family == 0x01 {
			let mut octets = [0u8; 4];
			octets.copy_from_slice(&addr[..4]);
			SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(octets), port))
		} else {
			SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(addr), port, 0, 0))
		};
		return Ok(socket_addr);
	}

	Err("в ответе STUN нет адреса".into())
}

// Оповещение в чат в виде "ник;ip:port"; возвращает id отправленного сообщения
fn announce(nick_a: &str, public: SocketAddr) -> Result<i64, String> {
	let text = format!("{nick_a};{public}");
	let mut link = Link::new().map_err(|e| e.to_string())?;
	link.send(&text).map_err(|e| e.to_string())
}

// Читаем id своих прошлых анонсов
fn read_ann_file() -> Vec<i64> {
	std::fs::read_to_string(ANN_FILE)
		.unwrap_or_default()
		.lines()
		.filter_map(|line| line.trim().parse().ok())
		.collect()
}

// Записываем id анонсов, которые сейчас есть в чате
fn write_ann_file(ids: &[i64]) {
	let text = ids
		.iter()
		.map(i64::to_string)
		.collect::<Vec<_>>()
		.join("\n");
	if let Err(e) = std::fs::write(ANN_FILE, text) {
		log_err!("Не удалось сохранить {ANN_FILE}: {e}");
	}
}

// Удаляем прошлые анонсы по их id; возвращаем те, которые не удалось удалить
fn delete_announcements(ids: Vec<i64>) -> Vec<i64> {
	if ids.is_empty() {
		return Vec::new();
	}
	let mut link = match Link::new() {
		Ok(link) => link,
		Err(e) => {
			log!("Не удалось загрузить hnet.dll — анонсы не удалены: {e}");
			return ids;
		}
	};
	let mut failed = Vec::new();
	for id in ids {
		match link.delete(id) {
			Ok(()) => {},
			Err(e) => {
				log!("Не удалось удалить анонс {id}: {e}");
				failed.push(id);
			},
		}
	}
	failed
}

// Раз в 2 секунды ищем в чате сообщение (b) формата "ник;ip:port".
// Нашли — отправляем адрес в канал и завершаемся
fn search_chat(nick_b: String, tx: std::sync::mpsc::Sender<SocketAddr>) {
	loop {
		thread::sleep(SEARCH_INTERVAL);

		match find_in_chat(&nick_b) {
			Ok(Some(addr)) => {
				let _ = tx.send(addr);
				return;
			},
			Ok(None) => {}, // не нашли — ждём следующую итерацию
			Err(e) => log!("Поиск в чате: {e}"),
		}
	}
}

// Ищем в чате самое свежее сообщение (b) и разбираем "ник;ip:port"
fn find_in_chat(nick: &str) -> Result<Option<SocketAddr>, String> {
	let mut link = Link::new().map_err(|e| e.to_string())?;
	let Some(message) = link.find(nick).map_err(|e| e.to_string())? else {
		return Ok(None);
	};
	// Формат оповещения: "ник;ip:port"
	let Some((msg_nick, addr)) = message.split_once(';') else {
		return Ok(None);
	};
	if msg_nick != nick {
		return Ok(None);
	}
	Ok(addr.trim().parse().ok())
}

// Активная отправка пакетов (b): 10-15 секунд (случайный таймаут).
// Получили пакет от (b) — соединение установлено
fn connect_phase(socket: &UdpSocket, b_addr: SocketAddr) -> Result<(), Box<dyn Error>> {
	let timeout_secs = 10 + (now_millis() % 6); // 10..=15 секунд
	log!("Установка соединения с {b_addr} (до {timeout_secs} сек активной отправки)");

	// Таймаут чтения = период отправки: по истечении шлём пакет заново
	socket.set_read_timeout(Some(CONNECT_SEND_INTERVAL))?;
	let deadline = Instant::now() + Duration::from_secs(timeout_secs);
	let mut buf = [0u8; 2048];
	let mut sent = 0u32;
	let mut received = 0u32;

	while Instant::now() < deadline {
		match socket.recv_from(&mut buf) {
			Ok((_, src)) => {
				received += 1;
				if src == b_addr {
					// сообщаем противной стороне, что соединение установлено
					socket.send_to(b"connected", b_addr)?;
					log!("Соединение с {b_addr} установлено");
					return Ok(());
				}
			},
			// На Windows истечение read-таймаута даёт 10060 (TimedOut),
			// на Unix — WouldBlock; в обоих случаях пакета от (b) нет —
			// отправляем свой пакет заново и продолжаем до дедлайна
			Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
				socket.send_to(b"connect", b_addr)?;
				sent += 1;
			},
			Err(e) => return Err(e.into()),
		}
	}

	Err(format!("соединение с {b_addr} не установлено за {timeout_secs} сек (отправлено {sent}, получено {received})").into())
}

// Установленное соединение: wintun-поток пересылает пакеты в (b) через
// общее состояние peer, здесь принимаем пакеты от (b) и записываем их
// в своё кольцо адаптера, пингуем (b) и пишем адреса обоих устройств
#[allow(clippy::too_many_arguments)]
fn established(
	socket: UdpSocket,
	peer: &Arc<Mutex<Option<(UdpSocket, SocketAddr)>>>,
	nick_a: String,
	tun: WintunDevice,
	tun_a: Ipv4Addr,
	public_a: SocketAddr,
	nick_b: String,
	tun_b: Ipv4Addr,
	b_addr: SocketAddr,
) {
	let last_recv = Arc::new(AtomicU64::new(now_millis()));
	let shutdown = Arc::new(AtomicBool::new(false));
	// фатальная ошибка приёма UDP — сразу рвём соединение
	let failed = Arc::new(AtomicBool::new(false));

	// размещаем сокет в общем состоянии — wintun-поток начнёт пересылку
	*peer.lock().unwrap() = Some((socket.try_clone().expect("не удалось скопировать сокет"), b_addr));

	log!(
		"Соединение установлено!\n  (a) {nick_a}: {tun_a} (публичный {public_a})\n  (b) {nick_b}: {tun_b} (публичный {b_addr})"
	);

	let udp_socket = socket.try_clone().expect("не удалось скопировать сокет");
	let udp = {
		let last_recv = last_recv.clone();
		let shutdown = shutdown.clone();
		let failed = failed.clone();
		let tun_for_udp = tun.clone();
		thread::spawn(move || udp_receiver(udp_socket, tun_for_udp, b_addr, last_recv, shutdown, failed))
	};
	let status_shutdown = shutdown.clone();
	let status = thread::spawn(move || status_printer(nick_a, tun_a, public_a, nick_b, tun_b, b_addr, status_shutdown));

	// Сторож: если от (b) нет сообщений больше 10 секунд — пингуем его
	// каждую секунду; если больше 15 секунд — переподключаемся
	loop {
		thread::sleep(Duration::from_secs(1));

		if failed.load(Ordering::Relaxed) {
			break;
		}
		let elapsed = now_millis().saturating_sub(last_recv.load(Ordering::Relaxed));
		if elapsed > RECONNECT_AFTER_MS {
			log!("Нет ответа от (b) более {} секунд — переподключение", RECONNECT_AFTER_MS / 1000);
			break;
		}
		if elapsed > PING_AFTER_MS && socket.send_to(b"ping", b_addr).is_err() {
			break;
		}
	}

	stop(&shutdown, udp);
	stop(&shutdown, status);
	// больше не пересылаем — wintun-поток вернётся в ожидание
	*peer.lock().unwrap() = None;
}

// Поток всей программы: читаем wintun и пересылаем в (b) пакеты,
// у которых IP назначения совпадает с адресом (b)
fn wintun_forwarder(tun: WintunDevice, peer: Arc<Mutex<Option<(UdpSocket, SocketAddr)>>>, tun_b: Ipv4Addr) {
	let mut buf = [0u8; 65535];
	loop {
		let n = match tun.recv(&mut buf) {
			Ok(n) => n,
			Err(e) => {
				log_err!("Ошибка чтения wintun: {e}");
				return;
			},
		};

		// IPv4-заголовок: версия в старших битах первого байта,
		// адрес назначения — байты 16..20
		if n < 20 || (buf[0] >> 4) != 4 {
			continue;
		}
		let dst = Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]);
		if dst != tun_b {
			continue;
		}

		// пересылаем только пока установлено соединение
		let Ok(peer) = peer.lock() else { continue };
		if let Some((socket, b_addr)) = &*peer {
			if let Err(e) = socket.send_to(&buf[..n], *b_addr) {
				log_err!("Ошибка отправки пакета на {b_addr}: {e}");
			}
		}
	}
}

// Принимаем UDP-пакеты от (b); любой пакет от (b) — это активность.
// Принимаем UDP-пакеты от (b); любой пакет от (b) — это активность.
// IP-пакеты записываем обратно в кольцо адаптера, на пинг отвечаем понгом
fn udp_receiver(
	socket: UdpSocket,
	tun: WintunDevice,
	b_addr: SocketAddr,
	last_recv: Arc<AtomicU64>,
	shutdown: Arc<AtomicBool>,
	failed: Arc<AtomicBool>,
) {
	socket.set_read_timeout(Some(Duration::from_secs(1))).ok();
	let mut buf = [0u8; 65535];
	loop {
		if shutdown.load(Ordering::Relaxed) {
			return;
		}
		match socket.recv_from(&mut buf) {
			Ok((n, src)) => {
				if src != b_addr {
					continue;
				}
				last_recv.store(now_millis(), Ordering::Relaxed);
				// IP-пакет: версия 4 в старших битах первого байта.
				// Служебные пакеты ("ping"/"pong"/"connect") начинаются
				// с букв латиницы, их старший полубайт 6-7 — не путаем
				if n >= 1 && (buf[0] >> 4) == 4 {
					if let Err(e) = tun.send(&buf[..n]) {
						log_err!("Ошибка записи пакета в wintun: {e}");
					}
				} else if &buf[..n] == b"ping" {
					let _ = socket.send_to(b"pong", b_addr);
				}
			},
			// истечение таймаута чтения — просто проверяем флаг остановки
			// (на Windows это 10060/TimedOut, на Unix — WouldBlock)
			Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {},
			Err(e) => {
				log_err!("Ошибка приёма UDP: {e}");
				failed.store(true, Ordering::Relaxed);
				return;
			},
		}
	}
}

// Во время установленного соединения пишем свой адрес (a)
// и адрес подключенного устройства (b)
fn status_printer(
	nick_a: String,
	tun_a: Ipv4Addr,
	public_a: SocketAddr,
	nick_b: String,
	tun_b: Ipv4Addr,
	b_addr: SocketAddr,
	shutdown: Arc<AtomicBool>,
) {
	loop {
		// спим по секундам, чтобы быстрее реагировать на остановку
		for _ in 0..STATUS_INTERVAL.as_secs() {
			thread::sleep(Duration::from_secs(1));
			if shutdown.load(Ordering::Relaxed) {
				return;
			}
		}
		log!(
			"[соединение] (a) {nick_a} {tun_a} публ. {public_a}  <->  (b) {nick_b} {tun_b} публ. {b_addr}"
		);
	}
}

// Раз в 10 секунд шлём UDP-пакет в интернет (тот же сокет — тот же порт),
// чтобы NAT не менял наш публичный порт
fn spawn_keepalive(socket: UdpSocket, shutdown: Arc<AtomicBool>) -> JoinHandle<()> {
	thread::spawn(move || {
		let mut tick = 0u32;
		loop {
			thread::sleep(Duration::from_secs(1));
			if shutdown.load(Ordering::Relaxed) {
				return;
			}
			tick += 1;
			if tick == KEEPALIVE_INTERVAL.as_secs() as u32 {
				tick = 0;
				if socket.send_to(b"keepalive", KEEPALIVE_TARGET).is_err() {
					return;
				}
			}
		}
	})
}