// ===== HuliNet core: P2P-узел =====
//
// Жизненный цикл узла (протокол HuliNet):
//  1. загрузить hnet_link.dll рядом с .exe, вызвать init() (токен из vk.token);
//  2. подчистить висящие анонсы прошлых запусков (id из hnet.state);
//  3. занять UDP-сокет, узнать внешний адрес через STUN;
//  4. отправить в VK-чат анонс `<ник>;<IP-hex 8>-<порт-hex 4>`,
//     id сообщения сохранить в hnet.state;
//  5. цикл:
//     - keepalive: пакеты на любой внешний адрес (освежают NAT-запись),
//     - find `<цель>;` в истории чата → hole punching: HELLO каждую секунду,
//       таймаут 60 с;
//     - перепроверка STUN: адрес сменился → переподать анонс,
//  6. пришёл ответ от пира → соединение установлено (поддерживаем HELLO);
//  7. Ctrl+C или провал punching → подчистка (удалить свой анонс), выход.

use std::{
	ffi::{c_char, CStr},
	net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs},
	path::PathBuf,
	sync::Arc,
	time::{Duration, Instant},
};

use libloading::Library;
use stunclient::StunClient;
use tokio::net::UdpSocket;

/// Имя DLL: ищется строго рядом с .exe.
const DLL_NAME: &str = "hnet_link.dll";
/// Файл с id наших анонсов (рядом с .exe).
const STATE_FILE: &str = "hnet.state";
/// STUN-сервер для получения внешнего адреса.
const STUN_SERVER: &str = "stun.sipnet.ru:3478";
/// Адреса для keepalive: подходит любой внешний — пакет лишь освежает
/// NAT-запись. Ошибки (ICMP от мёртвых адресов) глотаем.
const KEEPALIVE_TARGETS: [&str; 3] = ["178.36.15.224:17888", "8.8.8.8:53", "1.1.1.1:53"];

/// Интервал опроса VK про анонсы цели (следим за лимитами: не чаще раза в 2–3 с).
const VK_POLL: Duration = Duration::from_secs(3);
/// Интервал keepalive (таймаут NAT ~90 с).
const KEEPALIVE_EVERY: Duration = Duration::from_secs(10);
/// Интервал HELLO во время punching.
const PUNCH_EVERY: Duration = Duration::from_secs(1);
/// Интервал HELLO после установки соединения.
const HELLO_EVERY: Duration = Duration::from_secs(2);
/// Нет ответа за это время → соединение не удалось.
const PUNCH_TIMEOUT: Duration = Duration::from_secs(60);
/// Как часто перепроверять внешний адрес через STUN.
const STUN_RECHECK: Duration = Duration::from_secs(60);
/// Как часто логировать ошибки приёма (ICMP-шторм 10054 может
/// идти потоком при HELLO в мёртвый адрес — спамить лог незачем).
const RECV_ERR_LOG_EVERY: Duration = Duration::from_secs(30);
/// Пакет рукопожатия: `HNET1|<ник>`.
const HELLO_PREFIX: &str = "HNET1|";

// ===== DLL (hnet_link) =====

/// Указатели на экспорты DLL: сырые fn-указатели — `Copy`,
/// их безопасно двигать в `spawn_blocking`.
#[derive(Clone, Copy)]
struct VkLink {
	init: unsafe extern "C" fn(*mut c_char, i32) -> i32,
	announce: unsafe extern "C" fn(*const c_char, usize, *mut c_char, i32) -> i64,
	delete: unsafe extern "C" fn(i64, *mut c_char, i32) -> i32,
	find: unsafe extern "C" fn(*const c_char, usize, *mut c_char, i32) -> i32,
}

impl VkLink {
	/// init: загрузить токен из `vk.token`.
	async fn init(&self) -> Result<(), String> {
		let f = self.init;
		blocking("init", move || {
			let mut buf = [0i8; 512];
			// SAFETY: DLL соблюдает C-контракт; buf — наш локальный.
			let rc = unsafe { f(buf.as_mut_ptr(), buf.len() as i32) };
			if rc == 0 {
				Ok(())
			} else {
				Err(text_at(&buf))
			}
		})
		.await
	}

	/// announce: отправить сообщение, вернуть id сообщения.
	async fn announce(&self, text: &str) -> Result<i64, String> {
		let f = self.announce;
		let text = text.to_owned();
		blocking("announce", move || {
			let mut buf = [0i8; 512];
			// SAFETY: text жив до конца вызова; buf — наш локальный.
			let id = unsafe { f(text.as_ptr().cast(), text.len(), buf.as_mut_ptr(), buf.len() as i32) };
			if id > 0 {
				Ok(id)
			} else {
				Err(text_at(&buf))
			}
		})
		.await
	}

	/// delete: удалить сообщение из чата.
	async fn delete(&self, message_id: i64) -> Result<(), String> {
		let f = self.delete;
		blocking("delete", move || {
			let mut buf = [0i8; 512];
			// SAFETY: buf — наш локальный, C-контракт DLL соблюдён.
			let rc = unsafe { f(message_id, buf.as_mut_ptr(), buf.len() as i32) };
			if rc == 0 {
				Ok(())
			} else {
				Err(text_at(&buf))
			}
		})
		.await
	}

	/// find: первое сообщение, начинающееся с `prefix` (`None` — не найдено).
	async fn find(&self, prefix: &str) -> Result<Option<String>, String> {
		let f = self.find;
		let prefix = prefix.to_owned();
		blocking("find", move || {
			let mut buf = [0i8; 1024];
			// SAFETY: prefix жив до конца вызова; buf — наш локальный.
			let len = unsafe { f(prefix.as_ptr().cast(), prefix.len(), buf.as_mut_ptr(), buf.len() as i32) };
			match len {
				n if n > 0 => {
					if n as usize + 1 > buf.len() {
						eprintln!("find: сообщение длиннее буфера ({} байт) — текст усечён", n);
					}
					Ok(Some(text_at(&buf)))
				}
				0 => Ok(None),
				_ => Err(text_at(&buf)),
			}
		})
		.await
	}
}

/// Ищет DLL строго рядом с .exe и загружает её.
/// Возвращает экспорты + саму `Library` (она должна жить всё время работы).
fn load_link() -> Result<(VkLink, Library), String> {
	let path = exe_dir()?.join(DLL_NAME);
	if !path.is_file() {
		return Err(format!("`{DLL_NAME}` не найдена — положи её рядом с hnet.exe"));
	}

	// SAFETY: DLL загружается один раз; указатели валидны, пока жив `lib`.
	let lib = unsafe { Library::new(&path) }
		.map_err(|e| format!("не удалось загрузить `{}`: {e}", path.display()))?;

	let link = VkLink {
		init: sym(&lib, b"init\0")?,
		announce: sym(&lib, b"announce\0")?,
		delete: sym(&lib, b"delete\0")?,
		find: sym(&lib, b"find\0")?,
	};
	Ok((link, lib))
}

/// Забирает экспорт DLL по имени.
fn sym<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
	// SAFETY: `name` — NUL-терминированное имя экспорта; `T` — сигнатура из C-контракта.
	unsafe { lib.get::<T>(name) }
		.map(|s| *s)
		.map_err(|e| format!("в DLL нет экспорта `{}`: {e}", String::from_utf8_lossy(name)))
}

/// NUL-терминированный текст из буфера DLL (пустая строка, если буфер пуст).
fn text_at(buf: &[i8]) -> String {
	// SAFETY: DLL пишет NUL-терминацию при cap >= 1; буфер инициализирован нулями.
	let ptr = buf.as_ptr() as *const c_char;
	unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
}

/// Запускает блокирующее замыкание в отдельном потоке (вызовы DLL блокируют).
async fn blocking<T, F>(name: &str, f: F) -> Result<T, String>
where
	F: FnOnce() -> Result<T, String> + Send + 'static,
	T: Send + 'static,
{
	tokio::task::spawn_blocking(f)
		.await
		.map_err(|e| format!("{name}: задача не завершилась: {e}"))?
}

// ===== Директория и состояние (.exe, hnet.state) =====

/// Директория рядом с .exe: там лежат DLL, токен и состояние.
fn exe_dir() -> Result<PathBuf, String> {
	std::env::current_exe()
		.map_err(|e| format!("не удалось определить путь к .exe: {e}"))?
		.parent()
		.map(|p| p.to_path_buf())
		.filter(|p| !p.as_os_str().is_empty())
		.ok_or_else(|| "не удалось определить директорию .exe".to_owned())
}

/// Читает id наших анонсов из hnet.state (по одному на строку).
fn read_state() -> Vec<i64> {
	let Some(path) = exe_dir().ok().map(|d| d.join(STATE_FILE)) else {
		return Vec::new();
	};
	let Ok(raw) = std::fs::read_to_string(path) else {
		return Vec::new();
	};
	raw.lines().filter_map(|l| l.trim().parse().ok()).collect()
}

/// Перезаписывает hnet.state (id — по одному на строку).
fn write_state(ids: &[i64]) {
	let Some(path) = exe_dir().ok().map(|d| d.join(STATE_FILE)) else {
		return;
	};
	let content: String = ids.iter().map(|id| id.to_string()).collect::<Vec<_>>().join("\n");
	if let Err(e) = std::fs::write(path, content) {
		eprintln!("hnet.state: не удалось записать: {e}");
	}
}

// ===== Формат анонса =====

/// Текст анонса: `<ник>;<IP-hex 8>-<порт-hex 4>` (например `apple;CB8DF423-0C07`).
fn announce_text(nick: &str, addr: SocketAddr) -> String {
	// Протокол IPv4-only: STUN возвращает IPv4-адреса.
	let IpAddr::V4(v4) = addr.ip() else {
		unreachable!("IPv6 в протоколе не поддерживается")
	};
	let ip = u32::from_be_bytes(v4.octets());
	format!("{nick};{:08X}-{:04X}", ip, addr.port())
}

/// Разбирает анонс в `(ник, адрес)`; `None` — формат не тот.
fn parse_announce(msg: &str) -> Option<(String, SocketAddr)> {
	let (nick, addr) = msg.split_once(';')?;
	let (ip_hex, port_hex) = addr.split_once('-')?;
	let ip = u32::from_str_radix(ip_hex.trim(), 16).ok()?;
	let port = u16::from_str_radix(port_hex.trim(), 16).ok()?;
	Some((nick.to_owned(), SocketAddr::from((Ipv4Addr::from(ip), port))))
}

/// Проверка ника: без разделителей, которые использует формат анонса.
fn valid_nick(nick: &str) -> bool {
	!nick.is_empty() && !nick.chars().any(|c| c == ';' || c == '-' || c.is_whitespace())
}

/// Пакет рукопожатия: `HNET1|<ник>`.
fn hello(nick: &str) -> String {
	format!("{HELLO_PREFIX}{nick}")
}

// ===== STUN =====

/// Внешний адрес нашего сокета (STUN Binding).
async fn external_address(socket: &UdpSocket) -> Result<SocketAddr, String> {
	let server = STUN_SERVER
		.to_socket_addrs()
		.map_err(|e| format!("не удалось распознать адрес `{STUN_SERVER}`: {e}"))?
		.find(|a| a.is_ipv4())
		.ok_or_else(|| format!("для `{STUN_SERVER}` нет IPv4-адреса"))?;

	StunClient::new(server)
		.query_external_address_async(socket)
		.await
		.map_err(|e| format!("STUN-запрос к `{STUN_SERVER}` не удался: {e}"))
}

// ===== Операции с анонсами =====

/// Удаляет наш анонс из чата и убирает его id из hnet.state.
/// При ошибке id остаётся в state — при следующем запуске повторим.
async fn drop_announce(link: &VkLink, id: i64) -> bool {
	match link.delete(id).await {
		Ok(()) => {
			println!("delete: анонс {id} удалён из чата");
			let mut ids = read_state();
			ids.retain(|x| *x != id);
			write_state(&ids);
			true
		}
		Err(e) => {
			eprintln!("delete: анонс {id} не удалён: {e} (id останется в hnet.state)");
			false
		}
	}
}

/// Отправляет анонс `<ник>;<адрес>` и сохраняет его id в hnet.state.
async fn announce_and_save(link: &VkLink, nick: &str, addr: SocketAddr) -> Result<i64, String> {
	let text = announce_text(nick, addr);
	let id = link.announce(&text).await?;
	println!("announce: `{text}` → id {id}");
	let mut ids = read_state();
	ids.push(id);
	write_state(&ids);
	Ok(id)
}

// ===== main =====

#[tokio::main]
async fn main() {
	// CLI: hnet.exe <мой-ник> [цель (по умолчанию: banana)]
	let mut args = std::env::args().skip(1);
	let Some(my_nick) = args.next() else {
		eprintln!("Использование: hnet.exe <мой-ник> [цель (по умолчанию `banana`)]");
		return;
	};
	let target = args.next().unwrap_or_else(|| "banana".to_owned());

	for (who, nick) in [("мой-ник", my_nick.as_str()), ("цель", target.as_str())] {
		if !valid_nick(nick) {
			eprintln!("некорректный {who}: `{nick}` — без `;`, `-` и пробелов");
			return;
		}
	}
	if my_nick == target {
		eprintln!("мой-ник и цель совпадают — искать нечего");
		return;
	}

	if let Err(e) = run(&my_nick, &target).await {
		eprintln!("ошибка: {e}");
		std::process::exit(1);
	}
}

async fn run(my_nick: &str, target: &str) -> Result<(), String> {
	// 1) DLL: загрузка и инициализация.
	let (link, _lib) = load_link()?;
	link.init().await?;
	println!("init: OK (токен загружен)");

	// 2) Подчищаем висящие анонсы прошлых запусков.
	let pending = read_state();
	if !pending.is_empty() {
		println!("hnet.state: {} висящих анонсов — удаляю", pending.len());
		for id in pending {
			drop_announce(&link, id).await;
		}
	}

	// 3) Сокет и внешний адрес (ждём, пока STUN ответит).
	//    Arc — потому что UdpSocket не Clone, а сокет нужен и главному
	//    циклу (отправка), и задаче-приёмнику.
	let socket = Arc::new(
		UdpSocket::bind("0.0.0.0:0")
			.await
			.map_err(|e| format!("не удалось забиндить UDP-сокет: {e}"))?,
	);
	let mut my_addr = loop {
		match external_address(&socket).await {
			Ok(addr) => break addr,
			Err(e) => {
				eprintln!("{e} — пробую снова через 5 с");
				tokio::time::sleep(Duration::from_secs(5)).await;
			}
		}
	};
	println!("Мой внешний адрес: {my_addr}");

	// 4) Анонс + сохранение id.
	let mut my_id = announce_and_save(&link, my_nick, my_addr).await?;

	// 5) Основной цикл.
	let prefix = format!("{target};");
	let keepalive: Vec<SocketAddr> = KEEPALIVE_TARGETS.iter().filter_map(|t| t.parse().ok()).collect();
	let hello_pkt = hello(my_nick);

	let mut peer: Option<SocketAddr> = None; // пира, которого «пробиваем»
	let mut punch_start: Option<Instant> = None;
	let mut connected = false;

	let mut tick = tokio::time::interval(Duration::from_millis(250));
	let mut next_find = Instant::now();
	let mut next_keepalive = Instant::now();
	let mut next_hello = Instant::now();
	let mut next_stun = Instant::now() + STUN_RECHECK;
	let mut ka_idx = 0usize;

	println!("Ищу `{prefix}` в чате (каждые {} с)...", VK_POLL.as_secs());

	// Задача-приёмник: `recv_from().await` → канал. У токоговского UdpSocket
	// нет блокирующего приёма с адресом отправителя, поэтому так.
	let (tx, mut rx) = tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(16);
	let socket_rx = socket.clone();
	tokio::spawn(async move {
		let mut buf = [0u8; 1500];
		// Ошибки приёма (прежде всего ICMP→WSAECONNRESET при HELLO в
		// мёртвый адрес) ожидаемы и приходят потоком — логируем редко.
		let mut last_err_log: Option<Instant> = None;
		let mut suppressed = 0u64;
		loop {
			match socket_rx.recv_from(&mut buf).await {
				Ok((len, from)) => {
					if tx.send((from, buf[..len].to_vec())).await.is_err() {
						break; // главный цикл завершился
					}
				}
				Err(e) => {
					suppressed += 1;
					if last_err_log.is_none_or(|t| t.elapsed() >= RECV_ERR_LOG_EVERY) {
						if suppressed > 1 {
							eprintln!("recv: {e} (пропущено дублей: {})", suppressed - 1);
						} else {
							eprintln!("recv: {e}");
						}
						last_err_log = Some(Instant::now());
						suppressed = 0;
					}
				}
			}
		}
	});

	let ctrl_c = async {
		if tokio::signal::ctrl_c().await.is_ok() {
			println!("\nCtrl+C — завершаю работу");
		}
	};
	tokio::pin!(ctrl_c);

	loop {
		tokio::select! {
			_ = &mut ctrl_c => {
				drop_announce(&link, my_id).await;
				break;
			}
			_ = tick.tick() => {}
		}
		let now = Instant::now();

		// a) keepalive: освежаем NAT-запись (ошибки ожидаемы — просто логируем).
		if now >= next_keepalive && !keepalive.is_empty() {
			next_keepalive = now + KEEPALIVE_EVERY;
			let addr = keepalive[ka_idx % keepalive.len()];
			ka_idx = ka_idx.wrapping_add(1);
			if let Err(e) = socket.send_to(b"KA", addr).await {
				eprintln!("keepalive → {addr}: {e}");
			}
		}

		// b) приём: пакет от IP пира = соединение установлено.
		//    Если NAT пира сменил порт (ребаундинг) — переприсваиваем
		//    пир на новый адрес, HELLO дальше пойдут уже туда.
		while let Ok((from, payload)) = rx.try_recv() {
			if !peer.is_some_and(|p| p.ip() == from.ip()) {
				continue; // чужой пакет (ответы на keepalive, мусор) — игнор
			}
			if let Some(p) = peer.filter(|p| *p != from) {
				println!("Пир {target} сменил адрес: {p} → {from} (NAT-ребаундинг)");
			}
			peer = Some(from);
			if !connected {
				connected = true;
				println!(
					"Соединение с {target} ({from}) установлено: `{}`",
					String::from_utf8_lossy(&payload).trim()
				);
			}
		}

		// c) find анонса цели (пока не соединились).
		if !connected && now >= next_find {
			next_find = now + VK_POLL;
			match link.find(&prefix).await {
				Ok(Some(msg)) => {
					if let Some((nick, addr)) = parse_announce(&msg) {
						if nick == target && addr != my_addr && peer != Some(addr) {
							println!("find: `{msg}` → цель {addr}");
							peer = Some(addr);
							punch_start = Some(now);
							next_hello = Instant::now();
						}
					}
					// прочее (свой/чужой/мусор) — молча игнорируем
				}
				Ok(None) => {}
				Err(e) => eprintln!("find: {e}"),
			}
		}

		// d) HELLO: punching (каждую секунду) или поддержка соединения.
		if let Some(p) = peer {
			let every = if connected { HELLO_EVERY } else { PUNCH_EVERY };
			if now >= next_hello {
				next_hello = now + every;
				if let Err(e) = socket.send_to(hello_pkt.as_bytes(), p).await {
					eprintln!("HELLO → {p}: {e}");
				}
			}

			// Провал punching: 60 с без ответа.
			if !connected && punch_start.is_some_and(|t| t.elapsed() >= PUNCH_TIMEOUT) {
				eprintln!(
					"{} с без ответа — соединение с {target} не удалось",
					PUNCH_TIMEOUT.as_secs()
				);
				drop_announce(&link, my_id).await;
				std::process::exit(1);
			}
		}

		// e) смена внешнего адреса (перезагрузка роутера/другой порт) → переподать анонс.
		if now >= next_stun {
			next_stun = now + STUN_RECHECK;
			match external_address(&socket).await {
				Ok(addr) if addr != my_addr => {
					println!("Внешний адрес сменился: {my_addr} → {addr}");
					drop_announce(&link, my_id).await;
					match announce_and_save(&link, my_nick, addr).await {
						Ok(new_id) => {
							my_id = new_id;
							my_addr = addr;
						}
						Err(e) => eprintln!("re-announce: {e}"),
					}
				}
				Ok(_) => {}
				Err(e) => eprintln!("STUN re-check: {e}"),
			}
		}
	}

	Ok(())
}