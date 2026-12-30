fn main() {
	// манифест на запрос прав администратора (нужно для создания wintun-адаптера);
	// добавляем только к Windows-сборкам
	if std::env::var("TARGET").is_ok_and(|target| target.contains("windows")) {
		println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
		println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:level='requireAdministrator' uiAccess='false'");
	}
}