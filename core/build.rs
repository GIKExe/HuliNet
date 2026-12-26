fn main() {
	// манифест на запрос прав администратора (нужно для создания wintun-адаптера)
	println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
	println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:level='requireAdministrator' uiAccess='false'");
}
