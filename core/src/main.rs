// ===== HuliNet core: P2P-узел =====
//
// Жизненный цикл узла (протокол HuliNet):
//  1. загрузить hnet_link.dll рядом с .exe, вызвать init() (токен из vk.token);
//  2. подчистить висящие анонсы прошлых запусков (id из hnet.state);
//  3. занять UDP-сокет, узнать внешний адрес через STUN;
//  4. отправить в VK-чат анонс `<ник>;<IP-hex 8>-<порт-hex 4>`,
//     id сообщения сохранить в hnet.state;
//  5. цикл:
//     - find `<цель>;` в истории чата → hole punching: HELLO каждые 500 мс,
//       таймаут 15 с; провал → автопереподключение (не выход из программы),
//     - перепроверка STUN (только пока НЕ соединены): адрес сменился →
//       переподать анонс,
//  6. пришёл ответ от пира → соединение установлено: HELLO больше не шлём,
//     только keepalive — KA пиру каждые 10 с (отдельная задача, свой таймер:
//     VK/STUN не могут её задержать) + KACK-ответ на KA от пира. KA не
//     подтверждена KACK за 2 с → отправляем KA снова. Внешние KA-пакеты на
//     случайные адреса (освежение NAT) — каждые 10 с, всегда.
//     После соединения можно переписываться: строки из stdin улетают пиру;
//     нет пакетов от пира 15 с → соединение умерло → автопереподключение;
//  7. Ctrl+C → подчистка (удалить свой анонс), выход.
//
// Модули: config (настройки), log (метки времени), link (универсальный
// линк hnet_link.dll), state (hnet.state), announce (формат анонса),
// stun (внешний адрес), ka (keepalive). Здесь — CLI и главный цикл узла.

use std::{
	net::SocketAddr,
	sync::{
		Arc,
		Mutex,
		atomic::{AtomicBool, Ordering},
	},
	time::{Duration, Instant},
};

use tokio::{io::AsyncBufReadExt, net::UdpSocket};

// Макросы лога объявлены ДО mod-объявлений — так они видны во всех
// модулях крафта (вызывают crate::log::ts()).
/// Лог в stdout: `[время] сообщение`.
macro_rules! say {
	($($arg:tt)*) => {
		println!("[{}] {}", crate::log::ts(), format!($($arg)*))
	};
}

/// Лог в stderr: `[время] сообщение`.
macro_rules! warn {
	($($arg:tt)*) => {
		eprintln!("[{}] {}", crate::log::ts(), format!($($arg)*))
	};
}

mod announce;
mod config;
mod ka;
mod link;
mod log;
mod state;
mod stun;

use announce::{announce_and_save, drop_announce, hello, parse_announce, valid_nick};
use config::{
	DEAD_TIMEOUT, HELLO_PREFIX, KA_TXT, KACK_TXT, KEEPALIVE_EVERY, KEEPALIVE_TARGETS,
	MAX_CHAT_BYTES, PUNCH_EVERY, PUNCH_TIMEOUT, RECV_ERR_LOG_EVERY, STUN_RECHECK, VK_POLL,
};
use ka::{KaState, spawn_ka_task};
use state::read_state;
use stun::external_address;
use link::load_link;

// ===== main =====

#[tokio::main]
async fn main() {
	// CLI: hnet.exe <мой-ник> [цель (по умолчанию: banana)]
	let mut args = std::env::args().skip(1);
	let Some(my_nick) = args.next() else {
		warn!("Использование: hnet.exe <мой-ник> [цель (по умолчанию `banana`)]");
		return;
	};
	let target = args.next().unwrap_or_else(|| "banana".to_owned());

	for (who, nick) in [("мой-ник", my_nick.as_str()), ("цель", target.as_str())] {
		if !valid_nick(nick) {
			warn!("некорректный {who}: `{nick}` — без `;`, `-` и пробелов");
			return;
		}
	}
	if my_nick == target {
		warn!("мой-ник и цель совпадают — искать нечего");
		return;
	}

	if let Err(e) = run(&my_nick, &target).await {
		warn!("ошибка: {e}");
		std::process::exit(1);
	}
}

async fn run(my_nick: &str, target: &str) -> Result<(), String> {
	// 1) DLL: загрузка и инициализация.
	let (link, _lib) = load_link()?;
	link.init().await?;
	say!("init: OK (токен загружен)");

	// 2) Подчищаем висящие анонсы прошлых запусков.
	let pending = read_state();
	if !pending.is_empty() {
		say!("hnet.state: {} висящих анонсов — удаляю", pending.len());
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
	// Флаг «идёт STUN-запрос» (см. external_address): приёмник на это
	// время перестаёт читать сокет, чтобы STUN-клиент не воевал с ним
	// за пакеты.
	let stun_pause = Arc::new(AtomicBool::new(false));
	let mut my_addr = loop {
		match external_address(&socket, &stun_pause).await {
			Ok(addr) => break addr,
			Err(e) => {
				warn!("{e} — пробую снова через 5 с");
				tokio::time::sleep(Duration::from_secs(5)).await;
			}
		}
	};
	say!("Мой внешний адрес: {my_addr}");

	// 4) Анонс + сохранение id.
	let mut my_id = announce_and_save(&link, my_nick, my_addr).await?;

	// 5) Основной цикл.
	let prefix = format!("{target};");
	let keepalive: Vec<SocketAddr> = KEEPALIVE_TARGETS.iter().filter_map(|t| t.parse().ok()).collect();
	let hello_pkt = hello(my_nick);

	let mut peer: Option<SocketAddr> = None; // пира, которого «пробиваем»
	let mut punch_start: Option<Instant> = None;
	let mut connected = false;
	// Момент последнего пакета от пира: в живом соединении пир шлёт KA
	// каждые 10 с (+ KACK в ответ на наши) — если пакеты кончились,
	// считаем соединение мёртвым.
	let mut last_recv: Option<Instant> = None;

	let mut tick = tokio::time::interval(Duration::from_millis(250));
	let mut next_find = Instant::now();
	let mut next_keepalive = Instant::now();
	let mut next_hello = Instant::now();
	let mut next_stun = Instant::now() + STUN_RECHECK;
	let mut ka_idx = 0usize;

	say!("Ищу `{prefix}` в чате (каждые {} с)...", VK_POLL.as_secs());

	// Задача-приёмник: `recv_from().await` → канал. У UdpSocket из tokio
	// нет блокирующего приёма с адресом отправителя, поэтому так.
	// Во время STUN-запросов (флаг паузы) приём не идёт — пакеты копятся
	// в буфере ядра и читаются после запроса.
	let (tx, mut rx) = tokio::sync::mpsc::channel::<(SocketAddr, Vec<u8>)>(16);
	let socket_rx = socket.clone();
	let pause_rx = stun_pause.clone();
	tokio::spawn(async move {
		let mut buf = [0u8; 1500];
		// Ошибки приёма (прежде всего ICMP→WSAECONNRESET при HELLO в
		// мёртвый адрес) ожидаемы и приходят потоком — логируем редко.
		let mut last_err_log: Option<Instant> = None;
		let mut suppressed = 0u64;
		loop {
			if pause_rx.load(Ordering::SeqCst) {
				tokio::time::sleep(Duration::from_millis(20)).await;
				continue;
			}
			// Короткий таймаут, чтобы регулярно сверяться с флагом паузы.
			match tokio::time::timeout(Duration::from_millis(200), socket_rx.recv_from(&mut buf)).await {
				Ok(Ok((len, from))) => {
					if tx.send((from, buf[..len].to_vec())).await.is_err() {
						break; // главный цикл завершился
					}
				}
				Ok(Err(e)) => {
					suppressed += 1;
					if last_err_log.is_none_or(|t| t.elapsed() >= RECV_ERR_LOG_EVERY) {
						if suppressed > 1 {
							warn!("recv: {e} (пропущено дублей: {})", suppressed - 1);
						} else {
							warn!("recv: {e}");
						}
						last_err_log = Some(Instant::now());
						suppressed = 0;
					}
				}
				Err(_) => {} // 200 мс без пакетов — это не ошибка
			}
		}
	});

	// Общее состояние keepalive (главный цикл ↔ задача keepalive).
	let ka_state = Arc::new(Mutex::new(KaState::default()));

	// Задача keepalive (KA пиру + KACK-ответы): отдельная задача со своим
	// таймером — VK/STUN её не задерживают. Подробнее — ka.rs.
	spawn_ka_task(socket.clone(), ka_state.clone());

	// Сброс keepalive: KA-задача перестаёт слать KA. Вызывается при провале
	// пробивания и при детекции мёртвого соединения — иначе KA-задача
	// продолжала бы слать KA по устаревшему адресу.
	let ka_reset = {
		let ka = ka_state.clone();
		move || ka.lock().unwrap().reset()
	};

	// Чат: строки из stdin → пир. EOF (Ctrl+Z в Windows-консоли) закрывает
	// ветку чтения, чтобы select не крутился на пустом канале.
	let (tx_chat, mut rx_chat) = tokio::sync::mpsc::channel::<String>(32);
	tokio::spawn(async move {
		// BufReader даёт read_line: у самого tokio::io::Stdin его нет.
		let mut stdin = tokio::io::BufReader::new(tokio::io::stdin());
		let mut line = String::new();
		loop {
			line.clear();
			match stdin.read_line(&mut line).await {
				Ok(0) => break, // EOF
				Ok(_) => {
					let text = line.trim_end_matches(['\n', '\r']);
					if !text.is_empty() && tx_chat.send(text.to_owned()).await.is_err() {
						break; // главный цикл завершился
					}
				}
				Err(_) => break,
			}
		}
	});
	let mut chat_open = true;

	let ctrl_c = async {
		if tokio::signal::ctrl_c().await.is_ok() {
			say!("Ctrl+C — завершаю работу");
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
			msg = rx_chat.recv(), if chat_open => {
				match msg {
					Some(text) => {
						if !connected {
							warn!("«{text}» не отправлено: соединение ещё не установлено");
						} else if let Some(p) = peer {
							if text.len() > MAX_CHAT_BYTES {
								warn!("сообщение длиннее {MAX_CHAT_BYTES} байт — не отправлено");
							} else if let Err(e) = socket.send_to(text.as_bytes(), p).await {
								warn!("отправка → {p}: {e}");
							} else {
								say!("→ {target}: {text}");
							}
						}
					}
					None => chat_open = false, // stdin закрылся — больше не читаем
				}
			}
		}
		let now = Instant::now();

		// a) внешние KA: освежаем NAT-запись (ошибки ожидаемы — просто логируем).
		if now >= next_keepalive && !keepalive.is_empty() {
			next_keepalive = now + KEEPALIVE_EVERY;
			let addr = keepalive[ka_idx % keepalive.len()];
			ka_idx = ka_idx.wrapping_add(1);
			if let Err(e) = socket.send_to(KA_TXT.as_bytes(), addr).await {
				warn!("keepalive → {addr}: {e}");
			}
		}

		// b) приём: пакет от IP пира = соединение установлено.
		//    Если NAT пира сменил порт (ребаундинг) — переприсваиваем
		//    пир на новый адрес, KA/HELLO дальше пойдут уже туда.
		while let Ok((from, payload)) = rx.try_recv() {
			if !peer.is_some_and(|p| p.ip() == from.ip()) {
				continue; // чужой пакет (ответы на keepalive, мусор) — игнор
			}
			if let Some(p) = peer.filter(|p| *p != from) {
				say!("Пир {target} сменил адрес: {p} → {from} (NAT-ребаундинг)");
			}
			peer = Some(from);
			last_recv = Some(now);
			if !connected {
				connected = true;
				say!("Соединение с {target} ({from}) установлено");
			}
			// Задаче keepalive: соединение живо, адрес пира актуален.
			{
				let mut st = ka_state.lock().unwrap();
				st.active = connected;
				st.peer = Some(from);
			}
			// Служебные пакеты: KA от пира → ответить KACK (отправит задача
			// keepalive); KACK → наша KA подтверждена, повтор не нужен.
			let text = String::from_utf8_lossy(&payload);
			let text = text.trim();
			if text == KA_TXT {
				ka_state.lock().unwrap().ack = Some(from);
			} else if text == KACK_TXT {
				ka_state.lock().unwrap().pending = None;
			} else if connected && !text.is_empty() && !text.starts_with(HELLO_PREFIX) {
				// Текстовые сообщения чата (не HELLO) — печатаем.
				say!("💬 {target}: {text}");
			}
		}

		// c) find анонса цели (пока не соединились).
		if !connected && now >= next_find {
			next_find = now + VK_POLL;
			match link.find(&prefix).await {
				Ok(Some(msg)) => {
					if let Some((nick, addr)) = parse_announce(&msg) {
						if nick == target && addr != my_addr && peer != Some(addr) {
							say!("find: `{msg}` → цель {addr}");
							peer = Some(addr);
							punch_start = Some(now);
							next_hello = Instant::now();
						}
					}
					// прочее (свой/чужой/мусор) — молча игнорируем
				}
				Ok(None) => {}
				Err(e) => warn!("find: {e}"),
			}
		}

		// d) HELLO: только во время пробивания NAT (каждые 500 мс).
		//    В живом соединении HELLO не шлём — пиру работают KA
		//    (задача keepalive: каждые 10 с + повтор без KACK).
		if let Some(p) = peer {
			if !connected && now >= next_hello {
				next_hello = now + PUNCH_EVERY;
				if let Err(e) = socket.send_to(hello_pkt.as_bytes(), p).await {
					warn!("HELLO → {p}: {e}");
				}
			}

			// Провал punching: 15 с без ответа → автопереподключение (не выход):
			// анонс остаётся, find заново найдёт цель — пир мог перезапуститься,
			// и у него будет новый адрес.
			if !connected && punch_start.is_some_and(|t| t.elapsed() >= PUNCH_TIMEOUT) {
				warn!(
					"{} с без ответа — пробую переподключиться к {target}",
					PUNCH_TIMEOUT.as_secs()
				);
				peer = None;
				punch_start = None;
				next_stun = Instant::now(); // перед новым пробом проверить свой адрес
				ka_reset();
			}
		}

		// d2) Живость соединения: в живом соединении пир шлёт KA каждые
		//     KEEPALIVE_EVERY секунд (+ KACK в ответ на наши KA). Молчит
		//     дольше DEAD_TIMEOUT → соединение умерло → то же автопереподключение.
		if connected && last_recv.is_some_and(|t| t.elapsed() >= DEAD_TIMEOUT) {
			warn!(
				"нет пакетов от {target} {} с — соединение умерло, переподключаюсь",
				DEAD_TIMEOUT.as_secs()
			);
			connected = false;
			peer = None;
			punch_start = None;
			last_recv = None;
			next_stun = Instant::now();
			ka_reset();
		}

		// e) смена внешнего адреса (перезагрузка роутера/другой порт) → переподать
		//    анонс. Пока соединены — НЕ проверяем: NAT-запись держат KA-пакеты,
		//    а STUN-запрос на время отбирает сокет у задачи-приёмника и может
		//    съесть пакет от пира.
		if !connected && now >= next_stun {
			next_stun = now + STUN_RECHECK;
			match external_address(&socket, &stun_pause).await {
				Ok(addr) if addr != my_addr => {
					say!("Внешний адрес сменился: {my_addr} → {addr}");
					drop_announce(&link, my_id).await;
					match announce_and_save(&link, my_nick, addr).await {
						Ok(new_id) => {
							my_id = new_id;
							my_addr = addr;
						}
						Err(e) => warn!("re-announce: {e}"),
					}
				}
				Ok(_) => {}
				Err(e) => warn!("STUN re-check: {e}"),
			}
		}
	}

	Ok(())
}