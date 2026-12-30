// Туннельный адаптер для пересылки IP-пакетов между двумя машинами.
// На Windows работает через wintun.dll, на Linux — через /dev/net/tun;
// у обеих реализаций общий API: Device::new / recv / send.

#[cfg(windows)]
mod windows;
#[cfg(unix)]
mod linux;

#[cfg(windows)]
pub use windows::Device;
#[cfg(unix)]
pub use linux::Device;