use std::ffi::c_char;
use std::path::PathBuf;
use std::sync::OnceLock;

use rand::RngExt;
use serde::Serialize;
use vkclient::{Encoding, VkApi, VkApiBuilder};

/// Имя файла с токеном сообщества: ищется строго рядом с .exe.
const TOKEN_FILE: &str = "vk.token";
const CHANEL_ID: i64 = 2000000001;

/// Токен сообщества, загруженный через `init`.
static TOKEN: OnceLock<String> = OnceLock::new();

/// Один рантайм на всю DLL: создаётся при первом async-вызове,
/// переиспользуется всеми последующими (экономия ~0.5 мс на вызов).
/// `OnceLock<Result<..>>`, потому что создание рантайма может упасть.
static RT: OnceLock<Result<tokio::runtime::Runtime, String>> = OnceLock::new();

// ===== C-экспортные функции (ABI DLL) =====
//
// Общий контракт для всех функций: `buf`/`cap` — буфер для текста (ошибки
// или результата), NUL-терминирован, при нехватке места усечён; можно
// передать NULL/0, если не нужен.

/// Инициализация DLL: читает токен из `vk.token` (рядом с .exe).
///
/// Возврат: `0` — успех; `-1` — ошибка.
#[unsafe(no_mangle)]
pub extern "C" fn init(buf: *mut c_char, cap: i32) -> i32 {
	match try_init() {
		Ok(()) => 0,
		Err(msg) => {
			write_text(buf, cap, &msg);
			-1
		}
	}
}

/// Отправляет `text` (UTF-8) сообщением в VK-чат.
///
/// Возврат: `> 0` — id отправленного сообщения; `-1` — ошибка.
#[unsafe(no_mangle)]
pub extern "C" fn announce(mbuf: *const c_char, mlen: usize, buf: *mut c_char, cap: i32) -> i64 {
	if mbuf.is_null() {
		write_text(buf, cap, "mbuf is NULL");
		return -1;
	}

	// 1. Сырые байты → срез (пока не проверяем UTF-8!)
	let bytes: &[u8] = unsafe {
		std::slice::from_raw_parts(mbuf as *const u8, mlen as usize)
	};

	// 2. Проверка UTF-8 → &str
	let text: &str = match std::str::from_utf8(bytes) {
		Ok(s) => s,
		Err(e) => {
			write_text(buf, cap, &format!("не UTF-8: {e}"));
			return -1;
		}
	};

	match _announce(text) {
		Ok(id) => id, // id всегда положительный — успех
		Err(msg) => {
			write_text(buf, cap, &msg);
			-1
		}
	}
}

/// Удаляет сообщение из чата по `message_id` (должен быть `> 0`).
///
/// Возврат: `0` — удалено; `-1` — ошибка.
#[unsafe(no_mangle)]
pub extern "C" fn delete(message_id: i64, buf: *mut c_char, cap: i32) -> i32 {
	if message_id <= 0 {
		write_text(buf, cap, "delete: message_id должен быть положительным");
		return -1;
	}

	match _delete(message_id) {
		Ok(()) => 0,
		Err(msg) => {
			write_text(buf, cap, &msg);
			-1
		}
	}
}

/// Ищет в истории чата первое сообщение, начинающееся с `prefix` (UTF-8),
/// и пишет его текст в `buf`.
///
/// Возврат: `> 0` — полная длина найденного сообщения (в `buf` — усечённый
/// текст); `0` — не найдено; `-1` — ошибка.
#[unsafe(no_mangle)]
pub extern "C" fn find(prefix: *const c_char, plen: usize, buf: *mut c_char, cap: i32) -> i32 {
	if prefix.is_null() {
		write_text(buf, cap, "find: prefix is NULL");
		return -1;
	}

	let bytes: &[u8] = unsafe {
		std::slice::from_raw_parts(prefix as *const u8, plen as usize)
	};

	let prefix: &str = match std::str::from_utf8(bytes) {
		Ok(s) => s,
		Err(e) => {
			write_text(buf, cap, &format!("find: не UTF-8: {e}"));
			return -1;
		}
	};

	match _find(prefix) {
		Ok(Some(msg)) => {
			write_text(buf, cap, &msg);
			msg.len() as i32
		}
		Ok(None) => 0, // не найдено
		Err(msg) => {
			write_text(buf, cap, &msg);
			-1
		}
	}
}

// ===== Внутренняя логика =====

/// Возвращает общий рантайм DLL, создавая его при первом обращении.
fn runtime() -> Result<&'static tokio::runtime::Runtime, String> {
	RT.get_or_init(|| {
		tokio::runtime::Runtime::new()
			.map_err(|e| format!("рантайм не создан: {e}"))
	})
	.as_ref()
	.map_err(Clone::clone)
}

/// Пишет текст в буфер вызывающего. Always NUL-терминирован, если `cap >= 1`;
/// при нехватке места текст усечён.
fn write_text(buf: *mut c_char, cap: i32, msg: &str) {
	if buf.is_null() || cap <= 0 {
		return;
	}
	let cap = cap as usize;
	let bytes = msg.as_bytes();
	let n = bytes.len().min(cap - 1); // всегда оставляем место под NUL
	unsafe {
		std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf as *mut u8, n);
		*buf.add(n) = 0;
	}
}

/// VkApi с токеном из `init()`; ошибка, если токен не загружен.
fn api() -> Result<VkApi, String> {
	let token = token().ok_or("токен не загружен — вызовите init()")?;
	Ok(VkApiBuilder::new(token.to_string())
		.with_encoding(Encoding::Json)
		.into())
}

/// Отправляет `text` сообщением в VK (в круг).
///
/// `Ok(id)` — VK принял сообщение, `id` — id отправленного сообщения;
/// `Err` — текст ошибки для C-стороны.
fn _announce(text: &str) -> Result<i64, String> {
	let api = api()?;

	#[derive(Serialize)]
	struct Request<'a> {
		peer_id: i64,
		random_id: i64,
		message: &'a str,
	}

	// Общий рантайм DLL (создаётся один раз). Блокируем текущий поток,
	// пока идёт запрос — так C-сторона получает честный результат вызова.
	let rt = runtime()?;
	rt.block_on(async {
		let resp: Result<serde_json::Value, vkclient::VkApiError> = api
			.send_request(
				"messages.send",
				Request {
					peer_id: CHANEL_ID,
					random_id: unique_random_id(),
					message: text,
				},
			).await;

		match resp {
			// messages.send возвращает id отправленного сообщения (число).
			// Logs не пишем: вызывающая сторона логирует сама, иначе дубли.
			Ok(v) => match v.as_i64() {
				Some(id) => Ok(id),
				None => Err(format!("announce: VK вернул неожиданный ответ: {v}")),
			},
			Err(e) => Err(format!("announce: ошибка VK: {e}")),
		}
	})
}

/// Удаляет сообщение `message_id` из чата (`messages.delete`).
///
/// `Ok(())` — VK подтвердил удаление; `Err` — текст ошибки для C-стороны.
fn _delete(message_id: i64) -> Result<(), String> {
	let api = api()?;

	#[derive(Serialize)]
	struct Request {
		peer_id: i64,
		message_id: i64,
	}

	let rt = runtime()?;
	rt.block_on(async {
		// messages.delete возвращает 1 при успехе.
		let resp: Result<serde_json::Value, vkclient::VkApiError> = api
			.send_request(
				"messages.delete",
				Request {
					peer_id: CHANEL_ID,
					message_id,
				},
			).await;

		match resp {
			// Logs не пишем: вызывающая сторона логирует сама, иначе дубли.
			Ok(v) if v.as_i64() == Some(1) => Ok(()),
			Ok(v) => Err(format!("delete: VK вернул неожиданный ответ: {v}")),
			Err(e) => Err(format!("delete: ошибка VK: {e}")),
		}
	})
}

/// Возвращает историю чата: текст каждого сообщения (свежие → старые).
///
/// `Ok(vec)` — тексты сообщений; `Err` — текст ошибки.
fn _history() -> Result<Vec<String>, String> {
	let api = api()?;

	#[derive(Serialize)]
	struct Request {
		peer_id: i64,
		count: i64,
		extended: bool,
	}

	let rt = runtime()?;
	rt.block_on(async {
		// messages.getHistory: до 200 сообщений за запрос.
		// (Не messages.get — у него параметр `filter` теперь обязателен
		// со значением 8, и VK отваливается с ошибкой 100 при любом значении.)
		let resp: Result<serde_json::Value, vkclient::VkApiError> = api
			.send_request(
				"messages.getHistory",
				Request {
					peer_id: CHANEL_ID,
					count: 200,
					extended: false,
				},
			).await;

		// Ответ: { "count": N, "items": [ { "text": "...", ... }, ... ] }
		let items = match resp {
			Ok(v) => v
				.get("items")
				.and_then(serde_json::Value::as_array)
				.ok_or_else(|| format!("history: VK вернул неожиданный ответ: {v}"))?
				.clone(),
			Err(e) => return Err(format!("history: ошибка VK: {e}")),
		};

		let mut texts = Vec::with_capacity(items.len());
		for item in &items {
			if let Some(text) = item.get("text").and_then(serde_json::Value::as_str) {
				texts.push(text.to_owned());
			}
		}
		Ok(texts)
	})
}

/// Ищет в истории чата первое сообщение, начинающееся с `prefix`.
///
/// `Ok(Some(текст))` — найдено; `Ok(None)` — нет; `Err` — ошибка.
fn _find(prefix: &str) -> Result<Option<String>, String> {
	// Пустой префикс подходит под любое сообщение — но это, скорее, ошибка вызова.
	if prefix.is_empty() {
		return Err("find: пустой префикс".to_owned());
	}

	let history = _history()?;
	Ok(history.into_iter().find(|text| text.starts_with(prefix)))
}

/// Токен сообщества; `None`, если `init()` ещё не вызывался.
fn token() -> Option<&'static str> {
	TOKEN.get().map(String::as_str)
}

fn try_init() -> Result<(), String> {
	if TOKEN.get().is_some() {
		return Ok(()); // уже инициализированы
	}
	let token = load_token()?;
	// Если другой поток успел инициализировать первым — это не ошибка.
	let _ = TOKEN.set(token);
	Ok(())
}

/// Читает токен из файла и валидирует его.
fn load_token() -> Result<String, String> {
	let path = token_path()?;
	let raw = std::fs::read_to_string(&path)
		.map_err(|e| format!("не удалось прочитать `{}`: {e}", path.display()))?;
	let token = raw.trim();
	if token.is_empty() {
		return Err(format!("файл `{}` пуст", path.display()));
	}
	if token.chars().any(char::is_whitespace) {
		return Err("токен должен быть одной строкой — убери пробелы/переносы внутри".to_string());
	}
	Ok(token.to_string())
}

/// Путь к файлу токена: строго рядом с .exe (там же лежит и DLL).
fn token_path() -> Result<PathBuf, String> {
	let dir = std::env::current_exe()
		.map_err(|e| format!("не удалось определить путь к .exe: {e}"))?
		.parent()
		.ok_or_else(|| "не удалось определить директорию .exe".to_owned())?
		.to_path_buf();

	let path = dir.join(TOKEN_FILE);
	if path.is_file() {
		return Ok(path);
	}
	Err(format!(
		"файл `{TOKEN_FILE}` не найден рядом с .exe (ожидался в `{}`)",
		dir.display()
	))
}

/// Ненулевой положительный `random_id` для `messages.send` (требование VK):
/// случайные 63 бита (знак всегда `+`) и гарантированная единица в младшем бите.
fn unique_random_id() -> i64 {
	rand::rng().random::<i64>() & 0x7FFF_FFFF_FFFF_FFFF | 1
}
