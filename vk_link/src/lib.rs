use std::ffi::c_char;
use std::path::PathBuf;
use std::sync::OnceLock;

use rand::RngExt;
use serde::Serialize;
use vkclient::{Encoding, VkApi, VkApiBuilder};

/// Имя файла с токеном сообщества: ищется рядом с .exe, затем в текущей директории.
const TOKEN_FILE: &str = "vk.token";

/// Токен сообщества, загруженный через `init`.
static TOKEN: OnceLock<String> = OnceLock::new();

#[unsafe(no_mangle)]
pub extern "C" fn test() {
	// Токен должен быть загружен через init().
	let Some(token) = token() else {
		eprintln!("test: init() не вызывался — токен не загружен");
		return;
	};

	let api: VkApi = VkApiBuilder::new(token.to_string())
		.with_encoding(Encoding::Json)
		.into();

	#[derive(Serialize)]
	struct Request<'a> {
		peer_id: i64,
		random_id: i64,
		message: &'a str,
	}

	// send_request — async; внутри DLL своего рантайма нет, поэтому создаём его здесь.
	let rt = match tokio::runtime::Runtime::new() {
		Ok(rt) => rt,
		Err(e) => {
			eprintln!("test: рантайм не создан: {e}");
			return;
		}
	};

	rt.block_on(async {
		let resp: Result<serde_json::Value, vkclient::VkApiError> = api
			.send_request(
				"messages.send",
				Request {
					peer_id: 2000000001,
					random_id: unique_random_id(),
					message: "azaza",
				},
			)
			.await;
		match resp {
			Ok(v) => println!("test: {v}"),
			Err(e) => eprintln!("test: ошибка VK: {e}"),
		}
	});
}

/// Инициализация DLL: читает токен сообщества из файла `vk.token`.
///
/// # Контракт для C-стороны
/// - `buf`, `cap` — буфер для текста ошибки. Можно передать `NULL` и `0`,
///   если текст ошибки не нужен.
/// - Возврат: `0` — успех; `-1` — ошибка, в `buf` записан NUL-терминированный
///   текст (при нехватке места — усечённый, но всегда с NUL).
///
/// Повторный вызов после успеха — тоже `0`: токен не перечитывается.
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

/// Путь к файлу токена: сначала рядом с .exe, затем текущая директория.
fn token_path() -> Result<PathBuf, String> {
	let mut candidates: Vec<PathBuf> = Vec::new();
	if let Ok(exe) = std::env::current_exe() {
		if let Some(dir) = exe.parent() {
			candidates.push(dir.join(TOKEN_FILE));
		}
	}
	candidates.push(PathBuf::from(TOKEN_FILE));

	for path in candidates {
		if path.is_file() {
			return Ok(path);
		}
	}
	Err(format!(
		"файл `{TOKEN_FILE}` не найден (положи его рядом с .exe или в текущую директорию)"
	))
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

/// Ненулевой положительный `random_id` для `messages.send` (требование VK):
/// случайные 63 бита (знак всегда `+`) и гарантированная единица в младшем бите.
fn unique_random_id() -> i64 {
	rand::rng().random::<i64>() & 0x7FFF_FFFF_FFFF_FFFF | 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_reads_vk_token() {
        // Бережём реальный файл токена, если он уже лежит в директории.
        let backup = std::fs::read(TOKEN_FILE).ok();

        // 1. Файла нет — ошибка, текст в буфере.
        std::fs::remove_file(TOKEN_FILE).ok();
        let mut buf = [0i8; 256];
        let rc = unsafe { init(buf.as_mut_ptr(), 256) };
        assert_eq!(rc, -1);
        let msg =
            unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().into_owned();
        assert!(msg.contains("не найден"), "неожиданный текст: {msg}");

        // 2. Файл есть — успех; NULL-буфер допустим, если текст не нужен.
        std::fs::write(TOKEN_FILE, "  dummy_token_123\n").unwrap();
        let rc = unsafe { init(std::ptr::null_mut(), 0) };
        assert_eq!(rc, 0);
        assert_eq!(token(), Some("dummy_token_123")); // trim сработал

        // 3. Восстанавливаем файл как был.
        match backup {
            Some(b) => std::fs::write(TOKEN_FILE, b).unwrap(),
            None => {
                std::fs::remove_file(TOKEN_FILE).ok();
            }
        };
    }
}