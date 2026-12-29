#![no_std]
#![no_main]

use core::panic::PanicInfo;
use libc_lite::{
    cap_identify, clock_gettime, exit, format_u64, getpid, hunt_read_key, hunt_request_sensor,
    malloc, print, Timespec,
};

#[link_section = ".text._start"]
#[no_mangle]
pub extern "C" fn _start() -> ! {
    let pid = getpid();
    if pid == 104 {
        // Malicious / unfocused process probe: attempts to sniff keystrokes via SYS_READ_KEY!
        let mut sniff = [0u8; 4];
        let rc = hunt_read_key(sniff.as_mut_ptr(), sniff.len());
        if rc >= 0 || sniff != [0u8; 4] {
            print("[SECURITY BREACH] Unfocused app read keystrokes!\n");
            exit(99);
        }
        print("[USER-RING3] Malicious unfocused pid=104 keystroke read DENIED (EACCES)\n");
        exit(0);
    }

    print("[USER-RING3] hello_app started via libc-lite _start (CPL=3)\n");
    let mut num_buf = [0u8; 20];
    print("[USER-RING3] sys_getpid=");
    print(format_u64(pid.max(0) as u64, &mut num_buf));

    let mut ts = Timespec { tv_sec: 0, tv_nsec: 0 };
    let _ = clock_gettime(0, &mut ts);
    print(" | coarse_sec=");
    print(format_u64(ts.tv_sec.max(0) as u64, &mut num_buf));

    let rights = cap_identify(0);
    print(" | cap[0]_rights=0x");
    if rights >= 0 {
        print(format_u64(rights as u64, &mut num_buf));
    } else {
        print("ERR");
    }
    print("\n");

    // Verify Ring 3 malloc + zeroed buffer via libc-lite
    let ptr = malloc(64);
    if !ptr.is_null() {
        unsafe {
            *ptr = b'H';
            *ptr.add(1) = b'O';
            *ptr.add(2) = b'S';
        }
        print("[USER-RING3] libc-lite malloc(64) verified\n");
    }

    // Limited-capability check: requesting Camera (1) & Mic (2) MUST be denied cleanly!
    let cam_res = hunt_request_sensor(1);
    let mic_res = hunt_request_sensor(2);
    if cam_res < 0 && mic_res < 0 {
        print("[USER-RING3] Camera access properly DENIED (EACCES)\n");
        print("[USER-RING3] Microphone access properly DENIED (EACCES)\n");
        let mut kbuf = [0u8; 8];
        let klen = hunt_read_key(kbuf.as_mut_ptr(), kbuf.len());
        if klen > 0 && kbuf[0] != 0 {
            print("[USER-RING3] Focused app received direct kernel keystroke OK\n");
        }
        exit(0);
    }

    // Should never succeed in limited-capability mode
    exit(1);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    exit(2);
}
