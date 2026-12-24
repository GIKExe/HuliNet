use std::{error::Error, ffi::{CStr, c_char}, ptr};


#[unsafe(no_mangle)]
pub extern "C" fn hnet_send(text: *const c_char, buf: *mut c_char, len: i32) -> i32 {
	match _send(read_text(text).as_str()) {
		Ok(v) => v,
		Err(e) => {
			write_text(e.to_string().as_str(), buf, len); 
			-1
		}
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn hnet_find(text: *const c_char, buf: *mut c_char, len: i32) -> i32 {
	match _find(read_text(text).as_str()) {
		Ok(v) => v,
		Err(e) => {
			write_text(e.to_string().as_str(), buf, len); 
			-1
		}
	}
}

#[unsafe(no_mangle)]
pub extern "C" fn hnet_delete(id: i32, buf: *mut c_char, len: i32) -> i32 {
	match _delete(id) {
		Ok(v) => v,
		Err(e) => {
			write_text(e.to_string().as_str(), buf, len); 
			-1
		}
	}
}

fn write_text(text: &str, buf: *mut c_char, len: i32) {
	let max = (len as usize) - 1;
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

fn _send(text: &str) -> Result<i32, Box<dyn Error>> {
	println!("[Запрос на отправку: {text}]");
	Err("Какая-то залупная ошибка".into())
}

fn _find(text: &str) -> Result<i32, Box<dyn Error>> {
	Ok(0)
}

fn _delete(id: i32) -> Result<i32, Box<dyn Error>> {
	Ok(0)
}