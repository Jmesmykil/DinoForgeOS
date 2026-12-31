#![no_std]
#![no_main]

mod builtins;
mod exec;
mod shell_state;
mod sysconfig_e2e;

use core::fmt::Write;
use core::panic::PanicInfo;
use runtime_syslib::{Console, debug_read, exit};

use crate::exec::{exec_line, spawn_background_ex};
use crate::shell_state::{MAX_LINE_LEN, SHELL_PATH, ShellState};

#[unsafe(no_mangle)]
pub extern "C" fn _start() -> ! {
    let mut out = Console;
    let mut state = ShellState::new();
    let _ = writeln!(out, "[shell/r3] DinoForgeOS Shell ready (PATH={}).", SHELL_PATH);

    // Start core OS daemons immediately before dropping to the interactive shell so
    // physical hardware (Switch 1, handhelds, desktops) brings up `userd`, `serviced`,
    // and the live `sessiond` compositor without stalling on QEMU-only demo commands.
    match spawn_background_ex(&state, "/services/serviced", "--daemon --spawn") {
        Ok(pid) => {
            let _ = writeln!(out, "[init] started /services/serviced --daemon --spawn (pid={})", pid);
        }
        Err(e) => {
            let _ = writeln!(out, "[init] /services/serviced --daemon --spawn skipped: {}", e);
            for (svc_path, svc_args) in [
                ("/services/userd", "--daemon"),
                ("/services/sessiond", "--daemon"),
            ] {
                match spawn_background_ex(&state, svc_path, svc_args) {
                    Ok(pid) => {
                        let _ = writeln!(out, "[init] started {} {} (pid={})", svc_path, svc_args, pid);
                    }
                    Err(se) => {
                        let _ = writeln!(out, "[init] {} {} skipped: {}", svc_path, svc_args, se);
                    }
                }
            }
        }
    }

    // Keep kernel storage/DinoFS/BOOT.LOG diagnostics visible right above the final shell prompt.
    crate::builtins::print_proc_file("/proc/bootdiag", &mut out);

    let mut line_buf = [0u8; MAX_LINE_LEN];
    let mut pos = 0usize;
    let _ = write!(out, "dinoforge> ");
    loop {
        let mut ch = [0u8; 1];
        if debug_read(&mut ch, true) == 1 {
            let b = ch[0];
            if b == b'\r' || b == b'\n' {
                let _ = writeln!(out);
                let line = core::str::from_utf8(&line_buf[..pos]).unwrap_or("");
                let should_exit = exec_line(&mut state, line);
                pos = 0;
                if should_exit {
                    exit(0);
                }
                let _ = write!(out, "dinoforge> ");
            } else if (b == 0x08 || b == 0x7F) && pos > 0 {
                pos -= 1;
                let _ = write!(out, "\x08 \x08");
            } else if b >= 0x20 && b < 0x7F && pos < line_buf.len() {
                line_buf[pos] = b;
                pos += 1;
                let s = [b];
                if let Ok(ch_str) = core::str::from_utf8(&s) {
                    let _ = write!(out, "{}", ch_str);
                }
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let mut out = Console;
    let _ = writeln!(out, "[shell/r3] PANIC!");
    exit(1)
}
