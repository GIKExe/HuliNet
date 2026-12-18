// ===== Анонс: формат, проверка ника, отправка/удаление =====

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use crate::config::HELLO_PREFIX;
use crate::state::{read_state, write_state};
use crate::link::HnetLink;

/// Текст анонса: `<ник>;<IP-hex 8>-<порт-hex 4>` (например `apple;CB8DF423-0C07`).
pub fn announce_text(nick: &str, addr: SocketAddr) -> String {
	// Протокол IPv4-only: STUN возвращает IPv4-адреса.
	let IpAddr::V4(v4) = addr.ip() else {
		unreachable!("IPv6 в протоколе не поддерживается")
	};
	let ip = u32::from_be_bytes(v4.octets());
	format!("{nick};{:08X}-{:04X}", ip, addr.port())
}

/// Разбирает анонс в `(ник, адрес)`; `None` — формат не тот.
pub fn parse_announce(msg: &str) -> Option<(String, SocketAddr)> {
	let (nick, addr) = msg.split_once(';')?;
	let (ip_hex, port_hex) = addr.split_once('-')?;
	let ip = u32::from_str_radix(ip_hex.trim(), 16).ok()?;
	let port = u16::from_str_radix(port_hex.trim(), 16).ok()?;
	Some((nick.to_owned(), SocketAddr::from((Ipv4Addr::from(ip), port))))
}

/// Проверка ника: без разделителей, которые использует формат анонса.
pub fn valid_nick(nick: &str) -> bool {
	!nick.is_empty() && !nick.chars().any(|c| c == ';' || c == '-' || c.is_whitespace())
}

/// Пакет рукопожатия: `HNET1|<ник>`.
pub fn hello(nick: &str) -> String {
	format!("{HELLO_PREFIX}{nick}")
}

/// Удаляет наш анонс из чата и убирает его id из hnet.state.
/// При ошибке id остаётся в state — при следующем запуске повторим.
pub async fn drop_announce(link: &HnetLink, id: i64) -> bool {
	match link.delete(id).await {
		Ok(()) => {
			say!("delete: анонс {id} удалён из чата");
			let mut ids = read_state();
			ids.retain(|x| *x != id);
			write_state(&ids);
			true
		}
		Err(e) => {
			warn!("delete: анонс {id} не удалён: {e} (id останется в hnet.state)");
			false
		}
	}
}

/// Отправляет анонс `<ник>;<адрес>` и сохраняет его id в hnet.state.
pub async fn announce_and_save(link: &HnetLink, nick: &str, addr: SocketAddr) -> Result<i64, String> {
	let text = announce_text(nick, addr);
	let id = link.announce(&text).await?;
	say!("announce: `{text}` → id {id}");
	let mut ids = read_state();
	ids.push(id);
	write_state(&ids);
	Ok(id)
}