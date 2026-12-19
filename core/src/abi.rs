use std::{error::Error, ffi::c_ulonglong};

use libloading::Library;


#[cfg(target_os = "windows")]
fn get_lib_name() -> &'static str {
    "hnet.dll"
}

#[cfg(target_os = "linux")]
fn get_lib_name() -> &'static str {
    "hnet.so"
}

#[cfg(target_os = "macos")]
fn get_lib_name() -> &'static str {
    "hnet.dylib"
}

pub struct Link {
	add: unsafe extern "C" fn(c_ulonglong, c_ulonglong) -> c_ulonglong,
}

impl Link {
	pub fn add(&self, a: u64, b: u64) -> Result<u64, Box<dyn Error>> {
		let f = self.add;
		unsafe { Ok(f(a, b)) }
	}
}

fn sym<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
	unsafe { lib.get::<T>(name) }
		.map(|s| *s)
		.map_err(|e| format!("в DLL нет экспорта `{}`: {e}", String::from_utf8_lossy(name)))
}

pub fn load_lib() -> Result<(Link, Library), Box<dyn Error>> {
	
	let lib = unsafe {Library::new(get_lib_name())}?;
	let link = Link {
		add: sym(&lib, b"add\0")?,
	};
	Ok((link, lib))
}