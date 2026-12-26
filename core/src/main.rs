mod link;
mod utils;
mod wintun;

use std::error::Error;
use std::io::{ErrorKind, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::sync::{Arc, Mutex, OnceLock};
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
	fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
	fn GetStdHandle(handle: u32) -> *mut std::ffi::c_void;
	fn GetConsoleMode(handle: *mut std::ffi::c_void, mode: *mut u32) -> i32;
	fn SetConsoleMode(handle: *mut std::ffi::c_void, mode: u32) -> i32;
}

// Флаг корректного завершения: ставится обработчиком Ctrl+C,
// все фоновые потоки проверяют его и останавливаются
static SHUTDOWN: AtomicBool = AtomicBool::new(false);

// Консольный обработчик: Ctrl+C / Ctrl+Break / закрытие окна.
// Возвращаем 1 — «обработали», процесс не убивается аварийно
unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> i32 {
	SHUTDOWN.store(true, Ordering::Relaxed);
	1
}

// Включаем VT-обработку в терминале: без неё escape-последовательности
// перезаписи панели будут видны как мусор
fn enable_ansi() {
	const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
	unsafe {
		let stdout = GetStdHandle((-11i32) as u32); // STD_OUTPUT_HANDLE
		let mut mode = 0u32;
		if GetConsoleMode(stdout, &mut mode) != 0 {
			SetConsoleMode(stdout, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
		}
	}
}

// Обработчик Ctrl+C ставим после ввода никей: на этапе ввода
// обычное завершение процесса — так и нужно
fn install_ctrl_handler() {
	unsafe {
		SetConsoleCtrlHandler(Some(console_ctrl_handler), 1);
	}
}

// Метка времени «ЧЧ:ММ:СС.ммм» — префикс каждой строки лога
fn timestamp() -> String {
	let mut time: WinSystemTime = unsafe { std::mem::zeroed() };
	unsafe {
		GetLocalTime(&mut time);
	}
	format!("{:02}:{:02}:{:02}.{:03}", time.hour, time.minute, time.second, time.millis)
}

// Весь вывод лога печатаем с меткой времени и дублируем в файл
macro_rules! log {
	($($arg:tt)*) => {{
		let line = format!("[{}] {}", timestamp(), format!($($arg)*));
		println!("{line}");
		log_file(&line);
	}};
}

macro_rules! log_err {
	($($arg:tt)*) => {{
		let line = format!("[{}] {}", timestamp(), format!($($arg)*));
		eprintln!("{line}");
		log_file(&line);
	}};
}

const LOG_FILE: &str = "hnet.log";
static LOG_HANDLE: OnceLock<Mutex<std::fs::File>> = OnceLock::new();

// Открываем файл лога (дописываем в конец)
fn init_log_file() {
	match std::fs::OpenOptions::new().create(true).append(true).open(LOG_FILE) {
		Ok(file) => {
			let _ = LOG_HANDLE.set(Mutex::new(file));
		},
		Err(e) => eprintln!("Не удалось открыть {LOG_FILE}: {e}"),
	}
}

// Пишем строку в файл лога; ошибки записи игнорируем — консоль важнее
fn log_file(line: &str) {
	let Some(log) = LOG_HANDLE.get() else { return };
	if let Ok(mut file) = log.lock() {
		let _ = writeln!(file, "{line}");
	}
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

// Если от (b) нет сообщений больше 15 секунд — переподключаем соединение
const RECONNECT_AFTER_MS: u64 = 15_000;

// Регулярный пинг (b) — для измерения задержки
const PING_INTERVAL: Duration = Duration::from_secs(2);

// Периодичность обновления панели адресов в терминале
const STATUS_INTERVAL: Duration = Duration::from_secs(3);

// Задержка считается устаревшей, если последний ответ был давно
const RTT_STALE_MS: u64 = 5_000;

// Значение «задержки нет» в атомарном счётчике
const RTT_NONE: u64 = u64::MAX;

fn main() {
	init_log_file();
	enable_ansi();
	match run() {
		Ok(()) => log!("Завершение работы"),
		Err(e) => log_err!("Ошибка: {e}"),
	}
	// при любом завершении убираем свои анонсы из чата
	cleanup_announcements();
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

	// дальше начинаются анонсы и фоновые потоки — ставим обработчик Ctrl+C
	install_ctrl_handler();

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
		// корректное завершение по Ctrl+C
		if SHUTDOWN.load(Ordering::Relaxed) {
			return Ok(());
		}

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
				// при Ctrl+C поиск прерван штатно, а не ошибкой
				if SHUTDOWN.load(Ordering::Relaxed) {
					return Ok(());
				}
				return Err("поиск (b) прерван".into());
			},
		};
		log!("Сообщение (b) найдено: {b_addr}");

		// Пытаемся подключиться: активная отправка пакетов 10-15 секунд.
		// Не получилось — пересоздаём сокет и повторяем процедуру
		if let Err(e) = connect_phase(&socket, b_addr) {
			stop(&keepalive_shutdown, keepalive);
			if SHUTDOWN.load(Ordering::Relaxed) {
				return Ok(());
			}
			log!("{e} — пересоздаём сокет и повторяем процедуру");
			continue;
		}

		// Соединение установлено
		established(socket, &peer, nick_a.clone(), tun.clone(), tun_a, nick_b.clone(), tun_b, b_addr);
		stop(&keepalive_shutdown, keepalive);
		if SHUTDOWN.load(Ordering::Relaxed) {
			return Ok(());
		}
		log!("Переподключение...");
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

// При завершении работы удаляем свои анонсы из чата,
// чтобы противная сторона не пыталась подключаться к мёртвому адресу
fn cleanup_announcements() {
	let ids = read_ann_file();
	if ids.is_empty() {
		return;
	}
	log!("Удаляем анонсы из чата");
	let failed = delete_announcements(ids);
	write_ann_file(&failed);
}

// Раз в 2 секунды ищем в чате сообщение (b) формата "ник;ip:port".
// Нашли — отправляем адрес в канал и завершаемся
fn search_chat(nick_b: String, tx: std::sync::mpsc::Sender<SocketAddr>) {
	loop {
		if SHUTDOWN.load(Ordering::Relaxed) {
			return;
		}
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
		if SHUTDOWN.load(Ordering::Relaxed) {
			return Err("завершение работы прервало подключение".into());
		}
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
// в своё кольцо адаптера, регулярно пингуем (b) для измерения задержки
// и обновляем панель адресов в терминале
#[allow(clippy::too_many_arguments)]
fn established(
	socket: UdpSocket,
	peer: &Arc<Mutex<Option<(UdpSocket, SocketAddr)>>>,
	nick_a: String,
	tun: WintunDevice,
	tun_a: Ipv4Addr,
	nick_b: String,
	tun_b: Ipv4Addr,
	b_addr: SocketAddr,
) {
	let last_recv = Arc::new(AtomicU64::new(now_millis()));
	let shutdown = Arc::new(AtomicBool::new(false));
	// фатальная ошибка приёма UDP — сразу рвём соединение
	let failed = Arc::new(AtomicBool::new(false));
	// задержка в мс (RTT_NONE — ещё не измерена) и момент последнего ответа
	let rtt = Arc::new(AtomicU64::new(RTT_NONE));
	let last_pong = Arc::new(AtomicU64::new(now_millis()));
	// последний отправленный пинг: (номер, момент отправки) — для расчёта RTT
	let ping_sent: Arc<Mutex<(u64, Instant)>> = Arc::new(Mutex::new((0, Instant::now())));

	// размещаем сокет в общем состоянии — wintun-поток начнёт пересылку
	*peer.lock().unwrap() = Some((socket.try_clone().expect("не удалось скопировать сокет"), b_addr));

	let udp_socket = socket.try_clone().expect("не удалось скопировать сокет");
	let udp = {
		let last_recv = last_recv.clone();
		let shutdown = shutdown.clone();
		let failed = failed.clone();
		let rtt = rtt.clone();
		let last_pong = last_pong.clone();
		let ping_sent = ping_sent.clone();
		let tun_for_udp = tun.clone();
		thread::spawn(move || udp_receiver(udp_socket, tun_for_udp, b_addr, last_recv, shutdown, failed, rtt, last_pong, ping_sent))
	};
	let status_shutdown = shutdown.clone();
	let status = thread::spawn(move || status_printer(nick_a, tun_a, nick_b, tun_b, rtt, last_pong, status_shutdown));

	// Сторож и пинг: каждые PING_INTERVAL шлём (b) пинг с номером —
	// по эху считаем задержку; если от (b) нет сообщений больше
	// RECONNECT_AFTER_MS — переподключаемся
	let mut seq = 0u64;
	loop {
		thread::sleep(PING_INTERVAL);

		if failed.load(Ordering::Relaxed) || SHUTDOWN.load(Ordering::Relaxed) {
			break;
		}

		seq += 1;
		*ping_sent.lock().unwrap() = (seq, Instant::now());
		let mut ping = [0u8; 12];
		ping[..4].copy_from_slice(b"ping");
		ping[4..].copy_from_slice(&seq.to_le_bytes());
		if socket.send_to(&ping, b_addr).is_err() {
			break;
		}

		let elapsed = now_millis().saturating_sub(last_recv.load(Ordering::Relaxed));
		if elapsed > RECONNECT_AFTER_MS {
			log!("Нет ответа от (b) более {} секунд — переподключение", RECONNECT_AFTER_MS / 1000);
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
// IP-пакеты записываем обратно в кольцо адаптера, на пинг отвечаем
// эхом с тем же номером и считаем задержку
#[allow(clippy::too_many_arguments)]
fn udp_receiver(
	socket: UdpSocket,
	tun: WintunDevice,
	b_addr: SocketAddr,
	last_recv: Arc<AtomicU64>,
	shutdown: Arc<AtomicBool>,
	failed: Arc<AtomicBool>,
	rtt: Arc<AtomicU64>,
	last_pong: Arc<AtomicU64>,
	ping_sent: Arc<Mutex<(u64, Instant)>>,
) {
	socket.set_read_timeout(Some(Duration::from_secs(1))).ok();
	let mut buf = [0u8; 65535];
	loop {
		if shutdown.load(Ordering::Relaxed) || SHUTDOWN.load(Ordering::Relaxed) {
			return;
		}
		match socket.recv_from(&mut buf) {
			Ok((n, src)) => {
				if src != b_addr {
					continue;
				}
				last_recv.store(now_millis(), Ordering::Relaxed);
				// IP-пакет: версия 4 в старших битах первого байта.
				// Служебный пинг начинается с «ping», его полубайт 7 — не путаем
				if n >= 1 && (buf[0] >> 4) == 4 {
					if let Err(e) = tun.send(&buf[..n]) {
						log_err!("Ошибка записи пакета в wintun: {e}");
					}
				} else if n >= 12 && buf.starts_with(b"ping") {
					// эхо нашего пинга: если номер совпадает с последним
					// отправленным — засчитываем задержку
					let mut seq_bytes = [0u8; 8];
					seq_bytes.copy_from_slice(&buf[4..12]);
					let seq = u64::from_le_bytes(seq_bytes);
					{
						let sent = ping_sent.lock().unwrap();
						if sent.0 == seq {
							rtt.store(sent.1.elapsed().as_millis() as u64, Ordering::Relaxed);
						}
					}
					last_pong.store(now_millis(), Ordering::Relaxed);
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

// Во время установленного соединения обновляем панель: свои адреса и
// задержку. Экран полностью перезаписывается раз в STATUS_INTERVAL —
// в терминале не накапливается лишний вывод
fn status_printer(
	nick_a: String,
	tun_a: Ipv4Addr,
	nick_b: String,
	tun_b: Ipv4Addr,
	rtt: Arc<AtomicU64>,
	last_pong: Arc<AtomicU64>,
	shutdown: Arc<AtomicBool>,
) {
	let ticks = STATUS_INTERVAL.as_secs();
	loop {
		let rtt_value = rtt.load(Ordering::Relaxed);
		let stale = now_millis().saturating_sub(last_pong.load(Ordering::Relaxed)) > RTT_STALE_MS;
		let rtt_text = if rtt_value == RTT_NONE || stale {
			"нет ответа".to_string()
		} else {
			format!("{rtt_value} ms")
		};

		// \x1b[2J — очистить экран, \x1b[H — курсор в начало
		print!("\x1b[2J\x1b[H{nick_a} ( me ): {tun_a}\n{nick_b} (ping): {tun_b}  {rtt_text}\n");
		let _ = std::io::stdout().flush();

		// спим по секундам, чтобы быстрее реагировать на остановку
		for _ in 0..ticks {
			thread::sleep(Duration::from_secs(1));
			if shutdown.load(Ordering::Relaxed) || SHUTDOWN.load(Ordering::Relaxed) {
				return;
			}
		}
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