// ===== Keepalive: KA пиру с подтверждением KACK =====

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use crate::config::{KA_RETRY, KA_TXT, KACK_TXT, KEEPALIVE_EVERY};

/// Состояние keepalive, общее для главного цикла и задачи keepalive.
/// Захватывается на доли микросекунды; под замком — никаких await.
#[derive(Default)]
pub struct KaState {
	/// Живое соединение с пиром: KA шлётся пиру.
	pub active: bool,
	/// Адрес пира (актуален, когда active=true; меняется при NAT-ребаундинге).
	pub peer: Option<SocketAddr>,
	/// Наша KA пиру, ещё не подтверждённая KACK (для повтора через KA_RETRY).
	pub pending: Option<Instant>,
	/// KA от пира, на которую нужно ответить KACK.
	pub ack: Option<SocketAddr>,
}

impl KaState {
	/// Сброс (соединение умерло / провал пробивания): задача прекращает
	/// слать KA по устаревшему адресу.
	pub fn reset(&mut self) {
		self.active = false;
		self.peer = None;
		self.pending = None;
	}
}

/// Запускает задачу keepalive: KA пиру каждые KEEPALIVE_EVERY + повтор
/// через KA_RETRY без KACK + KACK-ответы на KA от пира.
///
/// Отдельная задача с собственным таймером — KA не задерживается, пока
/// главный цикл ждёт VK-опрос или STUN (блокирующие вызовы DLL): у KA
/// приоритет. Под замком — никаких await.
pub fn spawn_ka_task(socket: Arc<UdpSocket>, ka: Arc<Mutex<KaState>>) {
	tokio::spawn(async move {
		let mut next_ka = Instant::now();
		loop {
			tokio::time::sleep(Duration::from_millis(250)).await;
			let now = Instant::now();

			// 1) KACK на KA от пира — отправляем сразу, не дожидаясь
			//    главного цикла.
			let ack_to = ka.lock().unwrap().ack.take();
			if let Some(to) = ack_to {
				if let Err(e) = socket.send_to(KACK_TXT.as_bytes(), to).await {
					warn!("KACK → {to}: {e}");
				}
			}

			// 2) KA пиру: по расписанию (каждые 10 с) или повтор через
			//    KA_RETRY, если предыдущая KA не подтверждена KACK.
			let (active, peer, retry) = {
				let st = ka.lock().unwrap();
				(
					st.active,
					st.peer,
					st.pending.is_some_and(|t| t.elapsed() >= KA_RETRY),
				)
			};
			if !active {
				next_ka = now; // соединение умерло/ещё не установлено
				continue;
			}
			let Some(peer) = peer else {
				next_ka = now;
				continue;
			};
			if now >= next_ka || retry {
				ka.lock().unwrap().pending = Some(now);
				next_ka = now + KEEPALIVE_EVERY;
				if let Err(e) = socket.send_to(KA_TXT.as_bytes(), peer).await {
					warn!("KA → {peer}: {e}");
				}
			}
		}
	});
}