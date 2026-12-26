use std::ffi::CString;

use libloading::Library;

pub fn sym<T: Copy>(lib: &Library, name: &str) -> Result<T, String> {
	let c_name = match CString::new(name) {
		Ok(v) => v,
		Err(e) => return Err(e.to_string())
	};
	unsafe { lib.get::<T>(c_name) }
		.map(|s| *s)
		.map_err(|e| format!("в DLL нет экспорта `{}`: {e}", name))
}

