// ===== STUN: внешний адрес нашего сокета =====

use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};

use stunclient::StunClient;
use tokio::net::UdpSocket;

use crate::config::{STUN_SERVERS, STUN_TIMEOUT};

/// Внешний адрес нашего сокета (STUN Binding).
/// Серверы пробуем по очереди; на каждый — не дольше STUN_TIMEOUT.
///
/// ВАЖНО: на время запроса выставляется флаг `pause` — задача-приёмник
/// перестаёт читать сокет. STUN-клиент читает тот же сокет, и иначе они
/// «крадут» пакеты друг у друга: ответ STUN перехватывает приёмник
/// (→ таймаут), пакет от пира перехватывает STUN (→ потеря). Во время
/// паузы пакеты копятся в буфере ядра и читаются после запроса —
/// ничего не теряется.
pub async fn external_address(socket: &UdpSocket, pause: &AtomicBool) -> Result<SocketAddr, String> {
	pause.store(true, Ordering::SeqCst);
	let result = stun_query(socket).await;
	pause.store(false, Ordering::SeqCst);
	result
}

/// Опрос STUN-серверов по очереди (на каждый — не дольше STUN_TIMEOUT;
/// первый не ответил/недоступен — идём дальше).
async fn stun_query(socket: &UdpSocket) -> Result<SocketAddr, String> {
	let mut last_err = "STUN: ни один сервер не подошёл".to_owned();
	for name in STUN_SERVERS {
		let Some(server) = name
			.to_socket_addrs()
			.ok()
			.and_then(|mut addrs| addrs.find(|a| a.is_ipv4()))
		else {
			last_err = format!("STUN: для `{name}` нет IPv4-адреса");
			continue;
		};
		let mut client = StunClient::new(server);
		client.set_timeout(STUN_TIMEOUT);
		match client.query_external_address_async(socket).await {
			Ok(addr) => return Ok(addr),
			Err(e) => last_err = format!("STUN `{name}`: {e}"),
		}
	}
	Err(last_err)
}