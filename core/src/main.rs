mod link;
mod utils;

use std::error::Error;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{interval, sleep, timeout};
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::link::Link;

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

#[tokio::main]
async fn main() {
	match run().await {
		Ok(()) => {},
		Err(e) => println!("Ошибка: {e}"),
	}
}

async fn run() -> Result<(), Box<dyn Error>> {
	// 1) Ник (a): берём из файла или спрашиваем и сохраняем
	let nick_a = match read_nick_file() {
		Some(nick) => {
			println!("Ник (a): {nick} (файл {NICK_FILE})");
			nick
		},
		None => {
			let nick = prompt_nick("Введите ваш ник (a) — от 4 до 16 символов: ");
			if let Err(e) = std::fs::write(NICK_FILE, &nick) {
				eprintln!("Не удалось сохранить ник в {NICK_FILE}: {e}");
			}
			nick
		},
	};

	// 2) Ник (b) — спрашиваем при каждом запуске
	let nick_b = prompt_nick("Введите ник (b) пользователя, к которому подключаемся — от 4 до 16 символов: ");

	let tun_a = tun_ip(&nick_a);
	let tun_b = tun_ip(&nick_b);
	println!("Адрес адаптера (a): {tun_a}/{TUN_PREFIX}");
	println!("Адрес адаптера (b): {tun_b}/{TUN_PREFIX}");

	// Адаптер wintun создаётся один раз и переживает переподключения
	let tun = Arc::new(
		DeviceBuilder::new()
			.name(TUN_NAME)
			.ipv4(tun_a, TUN_PREFIX, None)
			.build_async()?
	);
	println!("Адаптер {TUN_NAME} создан с адресом {tun_a}");

	loop {
		// На каждую попытку подключения — новый сокет
		let socket = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
		println!("UDP-сокет: {}", socket.local_addr()?);

		// Один раз спрашиваем у STUN свой публичный адрес
		let public = match find_public_addr(&socket).await {
			Ok(public) => {
				println!("Публичный адрес: {public}");
				public
			},
			Err(e) => {
				println!("STUN не ответил: {e} — повторяем попытку");
				continue;
			},
		};

		// Оповещение в чат: "ник;ip:port"
		let ann_id = announce(&nick_a, public).await?;

		// Удаляем прошлые анонсы по сохранённым id; в файле остаётся
		// новый анонс и те, которые не удалось удалить
		let mut ids = vec![ann_id];
		ids.extend(delete_announcements(read_ann_file()).await);
		write_ann_file(&ids);

		// Раз в 10 секунд шлём UDP-пакеты в интернет, чтобы наш порт не менялся
		let keepalive = {
			let socket = socket.clone();
			tokio::spawn(async move {
				loop {
					sleep(KEEPALIVE_INTERVAL).await;
					if socket.send_to(b"keepalive", KEEPALIVE_TARGET).await.is_err() {
						break;
					}
				}
			})
		};

		// Параллельно ищем в чате ник (b) раз в 2 секунды
		let (tx, mut rx) = mpsc::channel(1);
		let search = tokio::spawn(search_chat(nick_b.clone(), tx));

		let Some(b_addr) = rx.recv().await else {
			search.abort();
			keepalive.abort();
			return Err("поиск (b) прерван".into());
		};
		search.abort();
		println!("Сообщение (b) найдено: {b_addr}");

		// Пытаемся подключиться: активная отправка пакетов 10-15 секунд.
		// Не получилось — пересоздаём сокет и повторяем процедуру
		if let Err(e) = connect_phase(&socket, b_addr).await {
			println!("{e} — пересоздаём сокет и повторяем процедуру");
			keepalive.abort();
			continue;
		}

		// Соединение установлено
		established(socket, tun.clone(), nick_a.clone(), tun_a, public, nick_b.clone(), tun_b, b_addr).await;
		println!("Переподключение...");
		keepalive.abort();
	}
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

async fn find_public_addr(socket: &UdpSocket) -> Result<SocketAddr, Box<dyn Error>> {
	let mut last_error = None;
	for server in stun_servers() {
		match stun_query(socket, &server).await {
			Ok(addr) => return Ok(addr),
			Err(e) => {
				println!("STUN {server}: {e}");
				last_error = Some(e);
			},
		}
	}
	Err(last_error.unwrap_or_else(|| "список STUN-серверов пуст".into()))
}

// Один STUN-запрос (Binding Request) и разбор ответа (RFC 5389)
async fn stun_query(socket: &UdpSocket, server: &str) -> Result<SocketAddr, Box<dyn Error>> {
	let mut tid = [0u8; 12];
	tid[..8].copy_from_slice(&now_millis().to_ne_bytes());
	tid[8..].copy_from_slice(&std::process::id().to_ne_bytes());

	let mut req = [0u8; 20];
	req[0..2].copy_from_slice(&[0x00, 0x01]);             // Binding Request
	req[2..4].copy_from_slice(&[0x00, 0x00]);             // без атрибутов
	req[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // magic cookie
	req[8..20].copy_from_slice(&tid);                    // transaction id

	socket.send_to(&req, server).await?;

	let mut buf = [0u8; 1024];
	let n = timeout(Duration::from_secs(5), socket.recv(&mut buf))
		.await
		.map_err(|_| "таймаут ожидания ответа STUN")??;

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
async fn announce(nick_a: &str, public: SocketAddr) -> Result<i64, String> {
	let text = format!("{nick_a};{public}");
	tokio::task::spawn_blocking(move || -> Result<i64, String> {
		let mut link = Link::new().map_err(|e| e.to_string())?;
		link.send(&text).map_err(|e| e.to_string())
	})
	.await
	.map_err(|e| format!("сбой задачи оповещения: {e}"))?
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
		eprintln!("Не удалось сохранить {ANN_FILE}: {e}");
	}
}

// Удаляем прошлые анонсы по их id; возвращаем те, которые не удалось удалить
async fn delete_announcements(ids: Vec<i64>) -> Vec<i64> {
	if ids.is_empty() {
		return Vec::new();
	}
	let backup = ids.clone();
	match tokio::task::spawn_blocking(move || {
		let mut link = match Link::new() {
			Ok(link) => link,
			Err(e) => {
				println!("Не удалось загрузить hnet.dll — анонсы не удалены: {e}");
				return ids;
			}
		};
		let mut failed = Vec::new();
		for id in ids {
			match link.delete(id) {
				Ok(()) => {},
				Err(e) => {
					println!("Не удалось удалить анонс {id}: {e}");
					failed.push(id);
				}
			}
		}
		failed
	})
	.await
	{
		Ok(failed) => failed,
		Err(e) => {
			eprintln!("Сбой задачи удаления анонсов: {e}");
			backup
		}
	}
}

// Раз в 2 секунды ищем в чате сообщение (b) формата "ник;ip:port".
// Нашли — отправляем адрес в канал и завершаемся
async fn search_chat(nick_b: String, tx: mpsc::Sender<SocketAddr>) {
	loop {
		sleep(SEARCH_INTERVAL).await;

		let nick = nick_b.clone();
		let result = tokio::task::spawn_blocking(move || -> Result<Option<SocketAddr>, String> {
			let mut link = Link::new().map_err(|e| e.to_string())?;
			let Some(message) = link.find(&nick).map_err(|e| e.to_string())? else {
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
		})
		.await;

		match result {
			Ok(Ok(Some(addr))) => {
				let _ = tx.send(addr).await;
				return;
			},
			Ok(Ok(None)) => {}, // не нашли — ждём следующую итерацию
			Ok(Err(e)) => println!("Поиск в чате: {e}"),
			Err(e) => eprintln!("Сбой задачи поиска: {e}"),
		}
	}
}

// Активная отправка пакетов (b): 10-15 секунд (случайный таймаут).
// Получили пакет от (b) — соединение установлено
async fn connect_phase(socket: &Arc<UdpSocket>, b_addr: SocketAddr) -> Result<(), Box<dyn Error>> {
	let timeout_secs = 10 + (now_millis() % 6); // 10..=15 секунд
	println!("Установка соединения с {b_addr} (до {timeout_secs} сек активной отправки)");

	let deadline = Instant::now() + Duration::from_secs(timeout_secs);
	let mut interval = interval(CONNECT_SEND_INTERVAL);
	let mut buf = [0u8; 2048];

	loop {
		if Instant::now() >= deadline {
			return Err(format!("соединение с {b_addr} не установлено за {timeout_secs} сек").into());
		}

		tokio::select! {
			_ = interval.tick() => {
				socket.send_to(b"connect", b_addr).await?;
			},
			received = socket.recv_from(&mut buf) => {
				let (_, src) = received?;
				if src == b_addr {
					// сообщаем противной стороне, что соединение установлено
					let _ = socket.send_to(b"connected", b_addr).await;
					println!("Соединение с {b_addr} установлено");
					return Ok(());
				}
			},
		}
	}
}

// Установленное соединение: пересылаем пакеты из wintun в (b),
// следим за ответами (b) и пишем адреса обоих устройств
async fn established(
	socket: Arc<UdpSocket>,
	tun: Arc<AsyncDevice>,
	nick_a: String,
	tun_a: Ipv4Addr,
	public_a: SocketAddr,
	nick_b: String,
	tun_b: Ipv4Addr,
	b_addr: SocketAddr,
) {
	let last_recv = Arc::new(AtomicU64::new(now_millis()));

	println!(
		"Соединение установлено!\n  (a) {nick_a}: {tun_a} (публичный {public_a})\n  (b) {nick_b}: {tun_b} (публичный {b_addr})"
	);

	let mut udp_task = tokio::spawn(udp_receiver(socket.clone(), b_addr, last_recv.clone()));
	let mut wintun_task = tokio::spawn(wintun_forwarder(tun, socket.clone(), b_addr, tun_b));
	let status_task = tokio::spawn(status_printer(nick_a, tun_a, public_a, nick_b, tun_b, b_addr));

	tokio::select! {
		_ = watchdog(&socket, b_addr, &last_recv) => {
			println!("Нет ответа от (b) более {} секунд — переподключение", RECONNECT_AFTER_MS / 1000);
		},
		r = &mut udp_task => {
			eprintln!("Приём UDP завершился: {r:?}");
		},
		r = &mut wintun_task => {
			eprintln!("Чтение wintun завершилось: {r:?}");
		},
	}

	udp_task.abort();
	wintun_task.abort();
	status_task.abort();
}

// Пересылаем пакеты из wintun в (b), если IP в заголовке пакета
// совпадает с адресом (b)
async fn wintun_forwarder(tun: Arc<AsyncDevice>, socket: Arc<UdpSocket>, b_addr: SocketAddr, tun_b: Ipv4Addr) {
	let mut buf = [0u8; 65535];
	loop {
		let n = match tun.recv(&mut buf).await {
			Ok(n) => n,
			Err(e) => {
				eprintln!("Ошибка чтения wintun: {e}");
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

		if let Err(e) = socket.send_to(&buf[..n], b_addr).await {
			eprintln!("Ошибка отправки пакета на {b_addr}: {e}");
			return;
		}
	}
}

// Принимаем UDP-пакеты от (b); любой пакет от (b) — это активность.
// На пинг отвечаем понгом
async fn udp_receiver(socket: Arc<UdpSocket>, b_addr: SocketAddr, last_recv: Arc<AtomicU64>) {
	let mut buf = [0u8; 2048];
	loop {
		let (n, src) = match socket.recv_from(&mut buf).await {
			Ok(v) => v,
			Err(e) => {
				eprintln!("Ошибка приёма UDP: {e}");
				return;
			},
		};
		if src != b_addr {
			continue;
		}
		last_recv.store(now_millis(), Ordering::Relaxed);
		if &buf[..n] == b"ping" {
			let _ = socket.send_to(b"pong", b_addr).await;
		}
	}
}

// Сторож соединения: если от (b) нет сообщений больше 10 секунд —
// пингуем его каждую секунду; если больше 15 секунд — возвращаемся
// (это означает переподключение)
async fn watchdog(socket: &Arc<UdpSocket>, b_addr: SocketAddr, last_recv: &AtomicU64) {
	loop {
		sleep(Duration::from_secs(1)).await;

		let elapsed = now_millis().saturating_sub(last_recv.load(Ordering::Relaxed));
		if elapsed > RECONNECT_AFTER_MS {
			return;
		}
		if elapsed > PING_AFTER_MS && socket.send_to(b"ping", b_addr).await.is_err() {
			return;
		}
	}
}

// Во время установленного соединения пишем свой адрес (a)
// и адрес подключенного устройства (b)
async fn status_printer(
	nick_a: String,
	tun_a: Ipv4Addr,
	public_a: SocketAddr,
	nick_b: String,
	tun_b: Ipv4Addr,
	b_addr: SocketAddr,
) {
	loop {
		sleep(STATUS_INTERVAL).await;
		println!(
			"[соединение] (a) {nick_a} {tun_a} публ. {public_a}  <->  (b) {nick_b} {tun_b} публ. {b_addr}"
		);
	}
}