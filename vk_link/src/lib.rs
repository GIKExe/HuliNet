use std::{error::Error, ffi::{CStr, c_char}, ptr, sync::OnceLock, time::{SystemTime, UNIX_EPOCH}};


const CHAT_PEER_ID: i64 = 2000000001;
const TOKEN_FILE: &str = "vk.token";
// Анонсы старше этого возраста не считаем: подключаться к
// устаревшему адресу бесполезно
const MAX_ANN_AGE_SECS: i64 = 5 * 60;

// Токен читается из файла один раз и кэшируется на всё время работы библиотеки
static TOKEN: OnceLock<Result<String, String>> = OnceLock::new();

// Токен ищем рядом с hnet.exe: запуск из другого каталога не ломает поиск
fn token_path() -> std::path::PathBuf {
	std::env::current_exe()
		.ok()
		.and_then(|exe| exe.parent().map(|dir| dir.join(TOKEN_FILE)))
		.unwrap_or_else(|| std::path::PathBuf::from(TOKEN_FILE))
}

fn token() -> Result<&'static str, Box<dyn Error>> {
	TOKEN.get_or_init(|| {
		std::fs::read_to_string(token_path())
			.map(|text| text.trim().to_string())
			.map_err(|e| format!("не удалось прочитать {TOKEN_FILE}: {e}"))
	})
	.as_ref()
	.map(|value| value.as_str())
	.map_err(|error| -> Box<dyn Error> { error.as_str().into() })
}


#[unsafe(no_mangle)]
pub extern "C" fn hnet_send(text: *const c_char, buf: *mut c_char, len: i32) -> i64 {
	match send(read_text(text).as_str()) {
		Ok(v) => v,
		Err(e) => {
			write_text(e.to_string().as_str(), buf, len); 
			-1
		}
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn hnet_find(text: *const c_char, buf: *mut c_char, len: i32) -> i32 {
	match find(read_text(text).as_str()) {
		Ok(Some(message)) => {
			write_text(&message, buf, len);
			1
		}
		Ok(None) => 0,
		Err(e) => {
			write_text(e.to_string().as_str(), buf, len); 
			-1
		}
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn hnet_delete(id: i64, buf: *mut c_char, len: i32) -> i32 {
	match delete(id) {
		Ok(v) => v,
		Err(e) => {
			write_text(e.to_string().as_str(), buf, len); 
			-1
		}
	}
}

fn write_text(text: &str, buf: *mut c_char, len: i32) {
	if buf.is_null() || len <= 0 {
		return;
	}
	let max = ((len as usize) - 1).min(text.len());
	let end = text.floor_char_boundary(max);
	let dst = buf.cast::<u8>();
	unsafe {
		ptr::copy_nonoverlapping(text.as_ptr(), dst, end);
		*dst.add(end) = 0;
	}
}

fn read_text(text: *const c_char) -> String {
	unsafe { CStr::from_ptr(text) }
		.to_string_lossy()
		.into_owned()
}

fn random() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default()
		.as_nanos() as u64
}

fn send(text: &str) -> Result<i64, Box<dyn Error>> {
	let body = [
		("peer_id", CHAT_PEER_ID.to_string()),
		("message", text.to_string()),
		("access_token", token()?.to_string()),
		("v", "5.199".to_string()),
		("random_id", random().to_string()),
	]
	.iter()
	.map(|(key, value)| format!("{}={}", urlencoding::encode(key), urlencoding::encode(value)))
	.collect::<Vec<_>>()
	.join("&");

	let response = minreq::post("https://api.vk.com/method/messages.send")
		.with_header("Content-Type", "application/x-www-form-urlencoded")
		.with_body(body)
		.with_timeout(10)
		.send()?;

	if response.status_code != 200 {
		return Err(format!("VK API вернул HTTP {}", response.status_code).into());
	}

	let json: serde_json::Value = serde_json::from_str(response.as_str()?)?;

	if let Some(error) = json.get("error") {
		let code = error.get("error_code").and_then(|v| v.as_i64()).unwrap_or_default();
		let msg = error.get("error_msg").and_then(|v| v.as_str()).unwrap_or("неизвестная ошибка");
		return Err(format!("ошибка VK (код {code}): {msg}").into());
	}

	Ok(json.get("response").and_then(|v| v.as_i64()).unwrap_or_default())
}

fn find(text: &str) -> Result<Option<String>, Box<dyn Error>> {
	let body = [
		("peer_id", CHAT_PEER_ID.to_string()),
		("count", "200".to_string()),
		("extended", "1".to_string()),
		("access_token", token()?.to_string()),
		("v", "5.199".to_string()),
		("random_id", random().to_string()),
	]
	.iter()
	.map(|(key, value)| format!("{}={}", urlencoding::encode(key), urlencoding::encode(value)))
	.collect::<Vec<_>>()
	.join("&");

	let response = minreq::post("https://api.vk.com/method/messages.getHistory")
		.with_header("Content-Type", "application/x-www-form-urlencoded")
		.with_body(body)
		.with_timeout(10)
		.send()?;

	if response.status_code != 200 {
		return Err(format!("VK API вернул HTTP {}", response.status_code).into());
	}

	let raw = response.as_str()?;
	let json: serde_json::Value = serde_json::from_str(raw)?;

	if let Some(error) = json.get("error") {
		let code = error.get("error_code").and_then(|v| v.as_i64()).unwrap_or_default();
		let msg = error.get("error_msg").and_then(|v| v.as_str()).unwrap_or("неизвестная ошибка");
		return Err(format!("ошибка VK (код {code}): {msg}").into());
	}

	let messages = json.get("response")
		.and_then(|response| response.get("items"))
		.and_then(|messages| messages.as_array())
		.ok_or_else(|| {
			// режем по границе символа: срез посреди UTF-8 — паника,
			// а паника через FFI убьёт весь процесс
			let end = raw.floor_char_boundary(raw.len().min(500));
			format!("некорректный ответ VK API: {}", &raw[..end])
		})?;

	let now = SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.map(|d| d.as_secs() as i64)
		.unwrap_or(0);

	// история возвращается от новых к старым — берём первое подходящее,
	// отбрасывая сообщения старше пяти минут
	for message in messages {
		let date = message.get("date").and_then(|v| v.as_i64()).unwrap_or(0);
		if now - date > MAX_ANN_AGE_SECS {
			continue;
		}
		let message_text = message.get("text").and_then(|v| v.as_str()).unwrap_or_default();
		if message_text.starts_with(text) {
			return Ok(Some(message_text.to_string()));
		}
	}

	Ok(None)
}

fn delete(id: i64) -> Result<i32, Box<dyn Error>> {
	let body = [
		("peer_id", CHAT_PEER_ID.to_string()),
		("conversation_message_ids", id.to_string()),
		("delete_for_all", "1".to_string()),
		("access_token", token()?.to_string()),
		("v", "5.199".to_string()),
		("random_id", random().to_string()),
	]
	.iter()
	.map(|(key, value)| format!("{}={}", urlencoding::encode(key), urlencoding::encode(value)))
	.collect::<Vec<_>>()
	.join("&");

	let response = minreq::post("https://api.vk.com/method/messages.delete")
		.with_header("Content-Type", "application/x-www-form-urlencoded")
		.with_body(body)
		.with_timeout(10)
		.send()?;

	if response.status_code != 200 {
		return Err(format!("VK API вернул HTTP {}", response.status_code).into());
	}

	let json: serde_json::Value = serde_json::from_str(response.as_str()?)?;

	if let Some(error) = json.get("error") {
		let code = error.get("error_code").and_then(|v| v.as_i64()).unwrap_or_default();
		let msg = error.get("error_msg").and_then(|v| v.as_str()).unwrap_or("неизвестная ошибка");
		return Err(format!("ошибка VK (код {code}): {msg}").into());
	}

	Ok(0)
}

