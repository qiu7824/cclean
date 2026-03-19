#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
#![allow(unsafe_op_in_unsafe_fn)]

mod app;
mod gdiplus;
mod scanner;
mod shell;
mod ui_base;
mod win_buffered_paint;

fn main() {
    if let Err(err) = app::run() {
        eprintln!("{err}");
    }
}
