// ===== Директория рядом с .exe и состояние (hnet.state) =====

use std::path::PathBuf;

/// Файл с id наших анонсов (рядом с .exe).
pub const STATE_FILE: &str = "hnet.state";

/// Директория рядом с .exe: там лежат DLL, токен и состояние.
pub fn exe_dir() -> Result<PathBuf, String> {
	std::env::current_exe()
		.map_err(|e| format!("не удалось определить путь к .exe: {e}"))?
		.parent()
		.map(|p| p.to_path_buf())
		.filter(|p| !p.as_os_str().is_empty())
		.ok_or_else(|| "не удалось определить директорию .exe".to_owned())
}

/// Читает id наших анонсов из hnet.state (по одному на строку).
pub fn read_state() -> Vec<i64> {
	let Some(path) = exe_dir().ok().map(|d| d.join(STATE_FILE)) else {
		return Vec::new();
	};
	let Ok(raw) = std::fs::read_to_string(path) else {
		return Vec::new();
	};
	raw.lines().filter_map(|l| l.trim().parse().ok()).collect()
}

/// Перезаписывает hnet.state (id — по одному на строку).
pub fn write_state(ids: &[i64]) {
	let Some(path) = exe_dir().ok().map(|d| d.join(STATE_FILE)) else {
		return;
	};
	let content: String = ids.iter().map(|id| id.to_string()).collect::<Vec<_>>().join("\n");
	if let Err(e) = std::fs::write(path, content) {
		warn!("hnet.state: не удалось записать: {e}");
	}
}